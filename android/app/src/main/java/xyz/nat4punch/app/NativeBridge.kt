package xyz.nat4punch.app

object NativeBridge {
    init {
        System.loadLibrary("nat4punch")
    }

    external fun initRuntime(dataDir: String, webPort: Int): String
    external fun registerTunOpener(callback: Any)
    external fun stopVpn()
}
