// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 *
 * Platform (non-PCI) driver for the aie4/aie2ps SoC parts.  This is the platform
 * counterpart of amdxdna_pci_drv.c: it owns module init/exit and the MODULE_*
 * metadata for the platform build and binds through an OF match table.  The PCI
 * and platform transports are mutually exclusive at build time
 * (CONFIG_DRM_ACCEL_AMDXDNA_PLAT selects the platform driver and drops
 * amdxdna_pci_drv.o).
 *
 * The shared DRM layer (amdxdna_drm.c, amdxdna_drm_drv) and the aie4 core are
 * compiled into both builds; this file provides only the platform bus glue and
 * hands the ioctls off to the aie4_plat_ops in dev_npu12_info.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_accel.h>
#include <drm/drm_drv.h>
#include <drm/drm_managed.h>
#include <linux/dma-mapping.h>
#include <linux/mod_devicetable.h>
#include <linux/of.h>
#include <linux/of_device.h>
#include <linux/of_reserved_mem.h>
#include <linux/platform_device.h>
#include <linux/pm_runtime.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>

#include "amdxdna_cbuf.h"
#include "amdxdna_ctx.h"
#include "amdxdna_debugfs.h"
#include "amdxdna_dpt.h"
#include "amdxdna_drv.h"
#include "amdxdna_gem.h"
#include "amdxdna_pm.h"
#include "amdxdna_plat_drv.h"

static void amdxdna_plat_drm_release(struct drm_device *drm, void *res)
{
	struct amdxdna_dev *xdna = res;

	amdxdna_carveout_fini(xdna);
	amdxdna_dpt_chan_fini(xdna);
	ida_destroy(&xdna->hwctx_ida);
}

static void amdxdna_fw_dev_release(struct device *dev)
{
	kfree(dev);
}

/*
 * The firmware DMA device: a child of ddev.dev with a 32-bit mask (the firmware
 * processor is 32-bit). When the DT names a "fw" reserved shared-dma-pool
 * (@fw_idx >= 0) bind it as this device's default pool -- its region should sit
 * below 4 GB; otherwise the 32-bit mask still keeps its system-CMA allocations
 * reachable. No IOMMU is involved, so a plain dma_direct child device is enough.
 *
 * of_dma_configure() gives the hand-rolled child the same DMA setup the OF core
 * applies to a bus device probed from @np: it installs dma_range_map from the DT
 * "dma-ranges" and picks up coherency from the "dma-coherent" property instead
 * of falling back to the arch default. The 32-bit coerce afterwards narrows the
 * mask to the firmware processor's reach.
 */
static struct device *amdxdna_fw_dma_dev_create(struct amdxdna_dev *xdna,
						struct device_node *np, int fw_idx)
{
	struct device *dev;
	int ret;

	dev = kzalloc_obj(*dev);
	if (!dev)
		return ERR_PTR(-ENOMEM);

	device_initialize(dev);
	dev->parent = xdna->ddev.dev;
	dev->release = amdxdna_fw_dev_release;
	dev_set_name(dev, "%s-fw", dev_name(xdna->ddev.dev));

	ret = device_add(dev);
	if (ret) {
		put_device(dev);
		return ERR_PTR(ret);
	}

	ret = of_dma_configure(dev, np, true);
	if (ret) {
		device_unregister(dev);
		return ERR_PTR(ret);
	}

	ret = dma_coerce_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret) {
		device_unregister(dev);
		return ERR_PTR(ret);
	}

	if (fw_idx >= 0) {
		ret = of_reserved_mem_device_init_by_idx(dev, np, fw_idx);
		if (ret) {
			device_unregister(dev);
			return ERR_PTR(ret);
		}
	}

	return dev;
}

/*
 * Set up the DT DMA regions from the amdxdna node's memory-region-names.
 * Firmware-visible driver buffers are allocated through a dedicated 32-bit child
 * device (xdna->fw_dma_dev), optionally backed by the "fw" reserved region; when
 * the DT does not name "fw" the child stays on 32-bit system CMA.
 */
static int amdxdna_mem_regions_init(struct amdxdna_dev *xdna, struct device_node *np)
{
	int aie_idx, fw_idx, ret;

	/* The AIE/CERT create-BO pool on ddev.dev is 64-bit; widen its mask. */
	ret = dma_set_mask_and_coherent(xdna->ddev.dev, DMA_BIT_MASK(64));
	if (ret) {
		XDNA_ERR(xdna, "Set 64-bit DMA mask failed, ret %d", ret);
		return ret;
	}

	/*
	 * Optional "aie" reserved region -> ddev.dev's default DMA pool, backing
	 * create-BOs. Absent it, create-BOs fall back to system CMA.
	 */
	aie_idx = of_property_match_string(np, "memory-region-names", "aie");
	if (aie_idx >= 0) {
		ret = of_reserved_mem_device_init_by_idx(xdna->ddev.dev, np, aie_idx);
		if (ret) {
			XDNA_ERR(xdna, "Bind aie region failed, ret %d", ret);
			return ret;
		}
		XDNA_INFO(xdna, "aie region bound to %s", dev_name(xdna->ddev.dev));
	}

	fw_idx = of_property_match_string(np, "memory-region-names", "fw");
	xdna->fw_dma_dev = amdxdna_fw_dma_dev_create(xdna, np, fw_idx);
	if (IS_ERR(xdna->fw_dma_dev)) {
		ret = PTR_ERR(xdna->fw_dma_dev);
		xdna->fw_dma_dev = NULL;
		goto release_aie;
	}
	XDNA_INFO(xdna, "fw dma dev %s (%s)", dev_name(xdna->fw_dma_dev),
		  fw_idx >= 0 ? "reserved region" : "32-bit system CMA");

	return 0;

release_aie:
	of_reserved_mem_device_release(xdna->ddev.dev);
	return ret;
}

static void amdxdna_mem_regions_fini(struct amdxdna_dev *xdna)
{
	if (xdna->fw_dma_dev) {
		of_reserved_mem_device_release(xdna->fw_dma_dev);
		device_unregister(xdna->fw_dma_dev);
		xdna->fw_dma_dev = NULL;
	}
	of_reserved_mem_device_release(xdna->ddev.dev);
}

static void amdxdna_mem_regions_release(struct drm_device *drm, void *res)
{
	amdxdna_mem_regions_fini(res);
}

/*
 * Enable runtime PM and hold a usage reference across ops->init().
 * amdxdna_pm_init() drops the reference and amdxdna_pm_fini() retakes it.
 * Holding it also keeps amdxdna_pm_init() from suspending synchronously
 * under dev_lock, which the runtime suspend callback also takes.
 */
static void amdxdna_plat_pm_init(struct device *dev)
{
	pm_runtime_get_noresume(dev);
	pm_runtime_set_active(dev);
	pm_runtime_enable(dev);
}

/* Undo amdxdna_plat_pm_init() and the forbid left by amdxdna_pm_fini(). */
static void amdxdna_plat_pm_fini(struct device *dev)
{
	pm_runtime_disable(dev);
	pm_runtime_set_suspended(dev);
	pm_runtime_dont_use_autosuspend(dev);
	pm_runtime_allow(dev);
	pm_runtime_put_noidle(dev);
}

static int amdxdna_plat_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	const struct amdxdna_dev_info *dev_info;
	struct amdxdna_dev *xdna;
	struct drm_device *ddev;
	int ret;

	dev_info = of_device_get_match_data(dev);
	if (!dev_info)
		return -ENODEV;

	xdna = devm_drm_dev_alloc(dev, &amdxdna_drm_drv, typeof(*xdna), ddev);
	if (IS_ERR(xdna))
		return PTR_ERR(xdna);
	ddev = &xdna->ddev;
	xdna->dev_info = dev_info;

	ret = drmm_mutex_init(ddev, &xdna->client_lock);
	if (ret)
		return ret;

	ret = drmm_mutex_init(ddev, &xdna->dev_lock);
	if (ret)
		return ret;

	ret = drmm_mutex_init(ddev, &xdna->coredump_lock);
	if (ret)
		return ret;

	init_rwsem(&xdna->notifier_lock);
	INIT_LIST_HEAD(&xdna->client_list);
	ida_init(&xdna->hwctx_ida);
	platform_set_drvdata(pdev, xdna);

	ret = amdxdna_dpt_chan_init(xdna);
	if (ret)
		return ret;

	ret = drmm_add_action(ddev, amdxdna_plat_drm_release, xdna);
	if (ret) {
		amdxdna_dpt_chan_fini(xdna);
		return ret;
	}

	if (IS_ENABLED(CONFIG_LOCKDEP)) {
		fs_reclaim_acquire(GFP_KERNEL);
		might_lock(&xdna->notifier_lock);
		fs_reclaim_release(GFP_KERNEL);
	}

	xdna->notifier_wq = drmm_alloc_ordered_workqueue(ddev, "notifier_wq", WQ_MEM_RECLAIM);
	if (IS_ERR(xdna->notifier_wq))
		return PTR_ERR(xdna->notifier_wq);

	/*
	 * Set up the DT DMA regions (the firmware device for the "fw" region)
	 * before device init -- the firmware handshake allocates mgmt buffers from
	 * the firmware device.
	 */
	ret = amdxdna_mem_regions_init(xdna, dev->of_node);
	if (ret) {
		XDNA_ERR(xdna, "DMA region init failed, ret %d", ret);
		return ret;
	}
	/*
	 * Tear the DMA regions down at the DRM device's final release, not in
	 * remove(): create-BOs from the "aie" CMA pool can outlive an unplug
	 * (drm_dev_unplug() does not close open files), and freeing them touches
	 * fw_dma_dev and the reserved pool.
	 */
	ret = drmm_add_action_or_reset(ddev, amdxdna_mem_regions_release, xdna);
	if (ret)
		return ret;

	amdxdna_plat_pm_init(dev);
	mutex_lock(&xdna->dev_lock);
	ret = xdna->dev_info->ops->init(xdna);
	mutex_unlock(&xdna->dev_lock);
	if (ret) {
		XDNA_ERR(xdna, "Hardware init failed, ret %d", ret);
		amdxdna_plat_pm_fini(dev);
		return ret;
	}

	ret = amdxdna_sysfs_init(xdna);
	if (ret) {
		XDNA_ERR(xdna, "Create amdxdna attrs failed: %d", ret);
		goto failed_dev_fini;
	}

	ret = drm_dev_register(ddev, 0);
	if (ret) {
		XDNA_ERR(xdna, "DRM register failed, ret %d", ret);
		goto failed_sysfs_fini;
	}

	amdxdna_debugfs_init(xdna);
	XDNA_INFO(xdna, "amdxdna platform device probed");
	return 0;

failed_sysfs_fini:
	amdxdna_sysfs_fini(xdna);
failed_dev_fini:
	pm_runtime_get_sync(dev);
	mutex_lock(&xdna->dev_lock);
	xdna->dev_info->ops->fini(xdna);
	mutex_unlock(&xdna->dev_lock);
	amdxdna_plat_pm_fini(dev);
	pm_runtime_put_noidle(dev);
	return ret;
}

static void amdxdna_plat_remove(struct platform_device *pdev)
{
	struct amdxdna_dev *xdna = platform_get_drvdata(pdev);
	struct amdxdna_client *client;

	/* Resume before taking dev_lock; the resume callback also takes it. */
	pm_runtime_get_sync(&pdev->dev);

	drm_dev_unplug(&xdna->ddev);
	amdxdna_sysfs_fini(xdna);

	mutex_lock(&xdna->client_lock);
	mutex_lock(&xdna->dev_lock);
	list_for_each_entry(client, &xdna->client_list, node) {
		amdxdna_hwctx_remove_all(client);
		amdxdna_sva_fini(client);
	}

	xdna->dev_info->ops->fini(xdna);
	mutex_unlock(&xdna->dev_lock);
	mutex_unlock(&xdna->client_lock);

	amdxdna_plat_pm_fini(&pdev->dev);
	pm_runtime_put_noidle(&pdev->dev);
}

static int amdxdna_plat_suspend(struct device *dev)
{
	int ret;

	/*
	 * Resume a runtime-suspended device first so hardware contexts are not
	 * suspended twice and runtime PM stays enabled for the suspend path.
	 */
	ret = pm_runtime_resume(dev);
	if (ret < 0)
		return ret;

	return amdxdna_pm_suspend(dev);
}

static const struct dev_pm_ops amdxdna_plat_pm_ops = {
	SYSTEM_SLEEP_PM_OPS(amdxdna_plat_suspend, amdxdna_pm_resume)
	RUNTIME_PM_OPS(amdxdna_pm_runtime_suspend, amdxdna_pm_runtime_resume, NULL)
};

/*
 * A platform amdxdna node advertises a part-specific "amd,xdna-<part>"
 * compatible (e.g. "amd,xdna-xc2ve3858" for the aie2ps/npu12 T50 part) followed
 * by the generic "amd,xdna".  Bind on the generic id -- one entry covers every
 * supported part -- and leave the part-specific string for userspace, which reads
 * it from the same compatible for display.
 */
static const struct of_device_id amdxdna_plat_of_match[] = {
	{ .compatible = "amd,xdna", .data = &dev_npu12_info },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, amdxdna_plat_of_match);

static struct platform_driver amdxdna_plat_driver = {
	.probe	= amdxdna_plat_probe,
	.remove	= amdxdna_plat_remove,
	.driver	= {
		.name		= "amdxdna",
		.of_match_table	= amdxdna_plat_of_match,
		.pm		= &amdxdna_plat_pm_ops,
	},
};

static int __init amdxdna_plat_init(void)
{
	int ret;

	ret = amdxdna_bo_free_wq_init();
	if (ret)
		return ret;

	ret = platform_driver_register(&amdxdna_plat_driver);
	if (ret)
		amdxdna_bo_free_wq_fini();

	return ret;
}

static void __exit amdxdna_plat_exit(void)
{
	platform_driver_unregister(&amdxdna_plat_driver);
	amdxdna_bo_free_wq_fini();
}

module_init(amdxdna_plat_init);
module_exit(amdxdna_plat_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XRT Team <runtimeca39d@amd.com>");
MODULE_DESCRIPTION("amdxdna platform driver");
