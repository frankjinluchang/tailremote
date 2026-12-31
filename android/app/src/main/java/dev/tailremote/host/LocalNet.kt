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
}
