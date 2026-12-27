class Safe(private val vault: EncryptedVault, private val webView: WebView) {
    fun saveToken(token: String) { vault.put("token", token) }
    fun open(url: String) {
        require(url.startsWith("https://example.com/"))
        webView.settings.javaScriptEnabled = false
        webView.loadUrl(url)
    }
    // Default platform trust manager stays in place, and tokens are
    // never logged. Backup is disabled in the safe manifest.
    fun debug() { Log.d("lab", "session refreshed") }
}
