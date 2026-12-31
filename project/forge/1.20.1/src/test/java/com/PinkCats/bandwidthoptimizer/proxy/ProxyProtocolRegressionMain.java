package com.PinkCats.bandwidthoptimizer.proxy;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public final class ProxyProtocolRegressionMain {

    private ProxyProtocolRegressionMain() {
    }

    public static void main(String[] args) throws Exception {
        assertTrustedProxySet();
        assertV2Ipv4();
        assertV2Ipv6();
        assertV2Ipv4MappedIpv6Source();
        assertV2Local();
        assertV2Unspecified();
        assertV2PermissiveProtocolNibble();
        assertV2WithTlv();
        assertV2MaxPayloadLength();
        assertV2ZeroSourcePortUsesPeerPort();
        assertV2HeaderThenPayload();
        assertV2Fragmented();
        assertNoHeaderPassThrough();
        assertUntrustedHeaderRejected();
        assertMalformedV2Rejected();
        System.out.println("Proxy protocol v2 real IP regression passed.");
    }

    private static void assertTrustedProxySet() throws Exception {
        AtomicInteger invalidEntries = new AtomicInteger();
        TrustedProxySet trusted = TrustedProxySet.parse(
                List.of("127.0.0.1", "[::1]", "::ffff:10.1.2.3",
                        "invalid", "localhost", "256.1.1.1", "10.0.0.0/8", "2001:db8::/32", "10.0.0.0/", "[::1"),
                entry -> invalidEntries.incrementAndGet()
        );
        check(invalidEntries.get() == 7, "expected 7 invalid entries, got " + invalidEntries.get());
        check(trusted.isTrusted(peer("127.0.0.1")), "loopback IPv4 must be trusted");
        check(trusted.isTrusted(peer("::1")), "bracketed loopback IPv6 must be trusted");
        check(trusted.isTrusted(peer("10.1.2.3")), "IPv4-mapped exact entry must normalize to IPv4");
        check(!trusted.isTrusted(peer("10.9.8.7")), "unlisted IPv4 must not be trusted");
        check(!trusted.isTrusted(peer("2001:db8::1")), "unlisted IPv6 must not be trusted");
        InetSocketAddress mappedLoopback = new InetSocketAddress(InetAddress.getByName("::ffff:127.0.0.1"), 1234);
        check(trusted.isTrusted(mappedLoopback), "IPv4-mapped loopback must match exact IPv4 rule");
        check(trusted.size() == 3, "expected 3 trusted addresses, got " + trusted.size());
        check(!TrustedProxySet.parse(List.of()).isTrusted(peer("127.0.0.1")), "empty list must trust nothing");
    }

    private static void assertV2Ipv4() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        byte[] header = v2Ipv4Proxy(ipv4(203, 0, 113, 9), ipv4(10, 0, 0, 1), 40000, 25565);
        harness.write(concat(header, ascii("MC")));
        harness.assertForwarded("203.0.113.9", 40000, false);
        harness.assertPayload("MC");
        harness.assertRemoved();
        harness.finish();
    }

    private static void assertV2Ipv6() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        byte[] source = InetAddress.getByName("2001:db8::1").getAddress();
        byte[] destination = InetAddress.getByName("2001:db8::2").getAddress();
        harness.write(concat(v2Ipv6Proxy(source, destination, 51234, 25565), ascii("V6")));
        harness.assertForwarded("2001:db8:0:0:0:0:0:1", 51234, true);
        harness.assertPayload("V6");
        harness.assertRemoved();
        harness.finish();
    }

    private static void assertV2Ipv4MappedIpv6Source() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        byte[] source = new byte[16];
        source[10] = (byte) 0xFF;
        source[11] = (byte) 0xFF;
        source[12] = (byte) 198;
        source[13] = 51;
        source[14] = 100;
        source[15] = 7;
        byte[] destination = InetAddress.getByName("2001:db8::2").getAddress();
        harness.write(concat(v2Ipv6Proxy(source, destination, 34567, 25565), ascii("M")));
        harness.assertForwarded("198.51.100.7", 34567, false);
        harness.assertPayload("M");
        harness.finish();
    }

    private static void assertV2Local() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        harness.write(concat(v2Header(0x20, 0x00, new byte[0]), ascii("LOCAL")));
        check(harness.forwarded.isEmpty(), "LOCAL command must not replace the peer address");
        harness.assertPayload("LOCAL");
        harness.assertRemoved();
        harness.finish();
    }

    private static void assertV2Unspecified() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        harness.write(concat(v2Header(0x21, 0x00, new byte[0]), ascii("UNSPEC")));
        check(harness.forwarded.isEmpty(), "UNSPEC family must not replace the peer address");
        harness.assertPayload("UNSPEC");
        harness.finish();
    }

    private static void assertV2PermissiveProtocolNibble() throws Exception {
        byte[] source = ipv4(203, 0, 113, 20);
        byte[] destination = ipv4(10, 0, 0, 1);
        for (int protocolNibble : new int[]{0x10, 0x12}) {
            Harness harness = new Harness("127.0.0.1");
            harness.write(concat(v2Ipv4Proxy(0x21, 0x10 | protocolNibble, source, destination, 41000, 25565),
                    ascii("P")));
            harness.assertForwarded("203.0.113.20", 41000, false);
            harness.assertPayload("P");
            harness.finish();
        }
        Harness ipv6 = new Harness("127.0.0.1");
        byte[] source6 = InetAddress.getByName("2001:db8::5").getAddress();
        byte[] destination6 = InetAddress.getByName("2001:db8::6").getAddress();
        ipv6.write(concat(v2Ipv6Proxy(0x21, 0x20, source6, destination6, 42000, 25565), ascii("Q")));
        ipv6.assertForwarded("2001:db8:0:0:0:0:0:5", 42000, true);
        ipv6.assertPayload("Q");
        ipv6.finish();
    }

    private static void assertV2WithTlv() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        byte[] payload = new byte[12 + 4];
        System.arraycopy(ipv4(192, 0, 2, 44), 0, payload, 0, 4);
        System.arraycopy(ipv4(10, 0, 0, 1), 0, payload, 4, 4);
        payload[8] = (byte) 0xC8;
        payload[9] = 0x01;
        payload[10] = (byte) 0x63;
        payload[11] = (byte) 0xDD;
        payload[12] = 0x01;
        payload[13] = 0x00;
        payload[14] = 0x00;
        payload[15] = 0x00;
        harness.write(concat(v2Header(0x21, 0x11, payload), ascii("TLV")));
        harness.assertForwarded("192.0.2.44", 51201, false);
        harness.assertPayload("TLV");
        harness.finish();
    }

    private static void assertV2MaxPayloadLength() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        harness.write(concat(v2Header(0x21, 0x00, new byte[0xFFFF]), ascii("MAX")));
        check(harness.forwarded.isEmpty(), "UNSPEC header with max payload must not replace the address");
        harness.assertPayload("MAX");
        harness.finish();
    }

    private static void assertV2ZeroSourcePortUsesPeerPort() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        harness.write(v2Ipv4Proxy(ipv4(203, 0, 113, 10), ipv4(10, 0, 0, 1), 0, 25565));
        harness.assertForwarded("203.0.113.10", 51000, false);
        harness.assertNoPayload();
        harness.finish();
    }

    private static void assertV2HeaderThenPayload() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        harness.write(v2Ipv4Proxy(ipv4(203, 0, 113, 11), ipv4(10, 0, 0, 1), 40001, 25565));
        harness.assertForwarded("203.0.113.11", 40001, false);
        harness.assertNoPayload();
        harness.assertRemoved();
        harness.write(ascii("NEXT"));
        harness.assertPayload("NEXT");
        harness.finish();
    }

    private static void assertV2Fragmented() throws Exception {
        Harness harness = new Harness("127.0.0.1");
        byte[] data = concat(v2Ipv4Proxy(ipv4(203, 0, 113, 12), ipv4(10, 0, 0, 1), 40002, 25565), ascii("FRAG"));
        harness.write(Arrays.copyOfRange(data, 0, 5));
        check(harness.forwarded.isEmpty(), "fragment must not apply before header completes");
        harness.assertNoPayload();
        harness.write(Arrays.copyOfRange(data, 5, 20));
        check(harness.forwarded.isEmpty(), "fragment must not apply before header completes");
        harness.assertNoPayload();
        harness.write(Arrays.copyOfRange(data, 20, data.length));
        harness.assertForwarded("203.0.113.12", 40002, false);
        harness.assertPayload("FRAG");
        harness.finish();
    }

    private static void assertNoHeaderPassThrough() throws Exception {
        Harness trusted = new Harness("127.0.0.1");
        trusted.write(ascii("normal minecraft handshake bytes"));
        check(trusted.forwarded.isEmpty(), "plain traffic must not change the address");
        trusted.assertPayload("normal minecraft handshake bytes");
        trusted.assertRemoved();
        trusted.finish();

        Harness untrusted = new Harness("203.0.113.50");
        untrusted.write(ascii("normal minecraft handshake bytes"));
        check(untrusted.forwarded.isEmpty(), "plain traffic must not change the address");
        untrusted.assertPayload("normal minecraft handshake bytes");
        untrusted.assertRemoved();
        untrusted.finish();
    }

    private static void assertUntrustedHeaderRejected() throws Exception {
        Harness v2 = new Harness("203.0.113.50");
        v2.write(concat(v2Ipv4Proxy(ipv4(203, 0, 113, 9), ipv4(10, 0, 0, 1), 40000, 25565), ascii("MC")));
        check(v2.forwarded.isEmpty(), "untrusted v2 header must not be applied");
        check(!v2.channel.isActive() || !v2.channel.isOpen(), "untrusted v2 header must close the connection");
        v2.assertNoPayload();
        v2.finishQuietly();
    }

    private static void assertMalformedV2Rejected() throws Exception {
        Harness badVersion = new Harness("127.0.0.1");
        badVersion.write(v2Header(0x11, 0x11, new byte[12]));
        check(badVersion.forwarded.isEmpty(), "bad version must not apply");
        check(!badVersion.channel.isActive() || !badVersion.channel.isOpen(), "bad version must close");
        badVersion.finishQuietly();

        Harness badCommand = new Harness("127.0.0.1");
        badCommand.write(v2Header(0x22, 0x11, new byte[12]));
        check(!badCommand.channel.isActive() || !badCommand.channel.isOpen(), "bad command must close");
        badCommand.finishQuietly();

        Harness truncated = new Harness("127.0.0.1");
        truncated.write(v2Header(0x21, 0x11, new byte[4]));
        check(truncated.forwarded.isEmpty(), "truncated address must not apply");
        check(!truncated.channel.isActive() || !truncated.channel.isOpen(), "truncated address must close");
        truncated.finishQuietly();

        Harness unsupportedFamily = new Harness("127.0.0.1");
        unsupportedFamily.write(v2Header(0x21, 0x41, new byte[0]));
        check(unsupportedFamily.forwarded.isEmpty(), "unsupported family must not apply");
        check(!unsupportedFamily.channel.isActive() || !unsupportedFamily.channel.isOpen(), "unsupported family must close");
        unsupportedFamily.finishQuietly();
    }

    private static byte[] v2Ipv4Proxy(byte[] source, byte[] destination, int sourcePort, int destinationPort) {
        return v2Ipv4Proxy(0x21, 0x11, source, destination, sourcePort, destinationPort);
    }

    private static byte[] v2Ipv4Proxy(int versionCommand, int familyProtocol, byte[] source,
                                      byte[] destination, int sourcePort, int destinationPort) {
        byte[] payload = new byte[12];
        System.arraycopy(source, 0, payload, 0, 4);
        System.arraycopy(destination, 0, payload, 4, 4);
        payload[8] = (byte) (sourcePort >>> 8);
        payload[9] = (byte) sourcePort;
        payload[10] = (byte) (destinationPort >>> 8);
        payload[11] = (byte) destinationPort;
        return v2Header(versionCommand, familyProtocol, payload);
    }

    private static byte[] v2Ipv6Proxy(byte[] source, byte[] destination, int sourcePort, int destinationPort) {
        return v2Ipv6Proxy(0x21, 0x21, source, destination, sourcePort, destinationPort);
    }

    private static byte[] v2Ipv6Proxy(int versionCommand, int familyProtocol, byte[] source,
                                      byte[] destination, int sourcePort, int destinationPort) {
        byte[] payload = new byte[36];
        System.arraycopy(source, 0, payload, 0, 16);
        System.arraycopy(destination, 0, payload, 16, 16);
        payload[32] = (byte) (sourcePort >>> 8);
        payload[33] = (byte) sourcePort;
        payload[34] = (byte) (destinationPort >>> 8);
        payload[35] = (byte) destinationPort;
        return v2Header(versionCommand, familyProtocol, payload);
    }

    private static byte[] v2Header(int versionCommand, int familyProtocol, byte[] payload) {
        byte[] header = new byte[16 + payload.length];
        byte[] signature = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};
        System.arraycopy(signature, 0, header, 0, signature.length);
        header[12] = (byte) versionCommand;
        header[13] = (byte) familyProtocol;
        header[14] = (byte) (payload.length >>> 8);
        header[15] = (byte) payload.length;
        System.arraycopy(payload, 0, header, 16, payload.length);
        return header;
    }

    private static InetSocketAddress peer(String address) throws Exception {
        return new InetSocketAddress(InetAddress.getByName(address), 51000);
    }

    private static byte[] ipv4(int a, int b, int c, int d) {
        return new byte[]{(byte) a, (byte) b, (byte) c, (byte) d};
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] result = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static final class Harness {
        private final EmbeddedChannel channel;
        private final List<InetSocketAddress> forwarded = new ArrayList<>();

        private Harness(String peerAddress) throws Exception {
            this.channel = new EmbeddedChannel(new ProxyProtocolDecoder(
                    peer(peerAddress),
                    TrustedProxySet.parse(List.of("127.0.0.1", "::1")),
                    false,
                    this.forwarded::add
            ));
        }

        private void write(byte[] bytes) {
            this.channel.writeInbound(Unpooled.wrappedBuffer(bytes));
        }

        private void assertForwarded(String hostAddress, int port, boolean expectIpv6) {
            check(this.forwarded.size() == 1, "expected exactly one forwarded address, got " + this.forwarded);
            InetSocketAddress address = this.forwarded.get(0);
            check(address.getPort() == port, "unexpected forwarded port: " + address);
            check(hostAddress.equals(address.getAddress().getHostAddress()), "unexpected forwarded host: " + address);
            check((address.getAddress() instanceof Inet6Address) == expectIpv6, "unexpected address family: " + address);
            if (!expectIpv6) {
                check(address.getAddress() instanceof Inet4Address, "expected IPv4 address");
            }
        }

        private void assertPayload(String expected) {
            Object inbound = this.channel.readInbound();
            check(inbound instanceof ByteBuf, "expected forwarded payload, got " + inbound);
            ByteBuf buffer = (ByteBuf) inbound;
            try {
                byte[] bytes = new byte[buffer.readableBytes()];
                buffer.readBytes(bytes);
                check(Arrays.equals(bytes, ascii(expected)), "unexpected forwarded payload: "
                        + new String(bytes, StandardCharsets.US_ASCII));
            } finally {
                buffer.release();
            }
            assertNoPayload();
        }

        private void assertNoPayload() {
            check(this.channel.readInbound() == null, "unexpected extra inbound payload");
        }

        private void assertRemoved() {
            check(this.channel.pipeline().get(ProxyProtocolDecoder.HANDLER_NAME) == null,
                    "decoder must remove itself after decision");
        }

        private void finish() {
            this.channel.finishAndReleaseAll();
        }

        private void finishQuietly() {
            try {
                this.channel.finishAndReleaseAll();
            } catch (RuntimeException ignored) {
            }
        }
    }
}
