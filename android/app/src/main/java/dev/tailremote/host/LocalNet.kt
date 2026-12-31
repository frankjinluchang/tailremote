package dev.tailremote.host

import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections

object LocalNet {
    /** Non-loopback IPv4 addresses of up, non-link-local interfaces (LAN / tailnet). */
    fun localIpv4s(): List<String> {
        val out = LinkedHashSet<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            for (iface in Collections.list(ifaces)) {
                val up = try {
                    iface.isUp
                } catch (_: Throwable) {
                    false
                }
                if (!up) continue
                val addrs = try {
                    Collections.list(iface.inetAddresses)
                } catch (_: Throwable) {
                    continue
                }
                for (addr in addrs) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val host = addr.hostAddress
                        if (!host.isNullOrEmpty()) out.add(host)
                    }
                }
            }
        } catch (_: Throwable) {
            // Fall through with whatever we collected.
        }
        return out.toList()
    }

    /** 100.64.0.0/10 is the Tailscale/CGNAT range used for tailnet addresses. */
    fun isTailnetIp(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return a == 100 && b in 64..127
    }

    fun tailnetIpv4s(): List<String> = localIpv4s().filter { isTailnetIp(it) }

    /** Addresses the host advertises to viewers (tailnet-only mode hides LAN addresses). */
    fun advertisedIpv4s(tailnetOnly: Boolean): List<String> =
        if (tailnetOnly) tailnetIpv4s() else localIpv4s()
}
