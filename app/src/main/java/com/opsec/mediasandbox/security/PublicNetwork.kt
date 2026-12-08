package com.opsec.mediasandbox.security

import okhttp3.Dns
import okhttp3.Interceptor
import okhttp3.Response
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

class PublicOnlyDns : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        if (hostname.isBlank()) {
            throw UnknownHostException("A host name is required")
        }

        val addresses = Dns.SYSTEM.lookup(hostname)
        if (addresses.isEmpty() || addresses.any(::isBlockedAddress)) {
            throw UnknownHostException("Host resolves to a blocked or empty address set")
        }
        return addresses
    }

    private fun isBlockedAddress(address: InetAddress): Boolean {
        if (
            address.isAnyLocalAddress ||
            address.isLoopbackAddress ||
            address.isLinkLocalAddress ||
            address.isSiteLocalAddress ||
            address.isMulticastAddress
        ) {
            return true
        }

        val bytes = address.address
        if (address is Inet4Address) {
            val first = bytes[0].toInt() and 0xff
            val second = bytes[1].toInt() and 0xff
            return first == 10 ||
                (first == 172 && second in 16..31) ||
                (first == 192 && second == 168) ||
                (first == 169 && second == 254)
        }

        if (address is Inet6Address) {
            val first = bytes[0].toInt() and 0xff
            return first and 0xfe == 0xfc
        }

        return true
    }
}

class HttpsPublicAddressInterceptor(
    private val dns: PublicOnlyDns
) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val url = request.url
        if (url.scheme != "https" || url.port != 443 || url.username.isNotEmpty() || url.password.isNotEmpty()) {
            throw IllegalArgumentException("Only credential-free HTTPS URLs on port 443 are allowed")
        }
        dns.lookup(url.host)
        return chain.proceed(request)
    }
}
