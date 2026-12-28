package ir.mili.proxyipradar.core

interface ScanProgressCallback {
    fun onProgress(progressJson: String)
}

object RustCoreBridge {
    init {
        System.loadLibrary("proxyip_core")
    }

    external fun nativeCancelScan()
    external fun nativeParseTarget(input: String): String
    external fun nativeResolveTarget(target: String, dohUrl: String): String
    external fun nativeCheckSingle(target: String, configJson: String): String
    external fun nativeBatchScan(
        targetsJson: String,
        configJson: String,
        callback: ScanProgressCallback,
    ): String
}
