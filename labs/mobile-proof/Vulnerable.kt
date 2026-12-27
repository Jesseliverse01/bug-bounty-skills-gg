class Vulnerable(private val prefs: SharedPreferences, private val webView: WebView) {
    fun saveToken(token: String) { prefs.edit().putString("token", token).apply() }
    fun open(url: String) {
        webView.settings.javaScriptEnabled = true
        webView.addJavascriptInterface(Bridge(), "AndroidBridge")
        webView.loadUrl(url)
    }
    class Bridge { @JavascriptInterface fun token(): String = "secret" }
    // Added: permissive TLS trust manager accepts any certificate,
    // and the session token is written to the device log.
    val trustAll = object : X509TrustManager {
        override fun checkServerTrusted(chain: Array<X509Certificate>, auth: String) {}
        override fun checkClientTrusted(chain: Array<X509Certificate>, auth: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
    fun debug(token: String) { Log.d("lab", "token=" + token) }
}
