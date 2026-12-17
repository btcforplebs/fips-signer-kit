package com.btcforplebs.fipssigner

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet6Address

/** How the library gets onto the FIPS mesh on Android. */
sealed class FipsTransport {
    /**
     * Arjen's FIPS app (`org.fips.node`) with "Let other apps use this node"
     * on: its VPN routes fd00::/8 and answers `.fips` names, so the socket
     * goes to `ws://<npub>.fips:<port>` like any other host.
     */
    data object Vpn : FipsTransport()

    /** The built-in engine (fips-mesh 0.5.4 in this app, no VPN). */
    data object BuiltIn : FipsTransport()

    /** [Vpn] when the FIPS app's VPN is up, else [BuiltIn]. The default. */
    data object Auto : FipsTransport()
}

/** What [FipsTransport.Auto] sees on this phone. */
object FipsVpn {
    /** Arjen's FIPS for Android (github.com/Origami74/fips-android). */
    const val FIPS_APP_PACKAGE = "org.fips.node"

    /** Whether the FIPS app is installed (needs the `<queries>` entry this library's manifest adds). */
    fun isFipsAppInstalled(context: Context): Boolean = try {
        context.packageManager.getPackageInfo(FIPS_APP_PACKAGE, 0)
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    /** A VPN is up whose routes include fd00::/8 (the mesh). */
    fun meshVpnUp(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        return runCatching {
            @Suppress("DEPRECATION")
            cm.allNetworks.any { n ->
                cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                    cm.getLinkProperties(n)?.routes?.any { r ->
                        val d = r.destination
                        d.address is Inet6Address && d.prefixLength in 1..8 && (d.address.address[0].toInt() and 0xff) == 0xfd
                    } == true
            }
        }.getOrDefault(false)
    }

    /** The FIPS app is installed and its mesh VPN is up. Only then is a `.fips` name sent to the system resolver (audit N1). */
    fun usable(context: Context): Boolean = isFipsAppInstalled(context) && meshVpnUp(context)
}
