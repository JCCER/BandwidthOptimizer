package com.PinkCats.bandwidthoptimizer.proxy;

import com.PinkCats.bandwidthoptimizer.Bandwidthoptimizer;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.ByteToMessageDecoder;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.function.Consumer;

/**
 * Parses a PROXY protocol v2 header before Minecraft framing starts.
 * Wire format: 12-byte signature, version/command nibble, address family/protocol byte,
 * 16-bit payload length, optional address block and ignored TLVs.
 */
public final class ProxyProtocolDecoder extends ByteToMessageDecoder {

    public static final String HANDLER_NAME = "bandwidthoptimizer_proxy_protocol";

    private static final byte[] V2_SIGNATURE = {
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
    };
    private static final int V2_HEADER_PREFIX_BYTES = 16;
    private static final int V2_VERSION = 2;
    private static final int V2_COMMAND_LOCAL = 0;
    private static final int V2_COMMAND_PROXY = 1;
    private static final int V2_FAMILY_UNSPEC = 0;
    private static final int V2_FAMILY_INET = 1;
    private static final int V2_FAMILY_INET6 = 2;
    private static final int V2_FAMILY_UNIX = 3;

    private final InetSocketAddress proxyPeer;
    private final boolean trustedProxyPeer;
    private final boolean logForwardedAddresses;
    private final Consumer<InetSocketAddress> forwardedAddressSink;
    private boolean decided;

    public ProxyProtocolDecoder(
            InetSocketAddress proxyPeer,
            TrustedProxySet trustedProxies,
            boolean logForwardedAddresses,
            Consumer<InetSocketAddress> forwardedAddressSink
    ) {
        this.proxyPeer = proxyPeer;
        this.trustedProxyPeer = trustedProxies != null && trustedProxies.isTrusted(proxyPeer);
        this.logForwardedAddresses = logForwardedAddresses;
        this.forwardedAddressSink = forwardedAddressSink;
    }

    @Override
    protected void decode(ChannelHandlerContext context, ByteBuf in, List<Object> out) {
        if (this.decided) {
            return;
        }
        int readable = in.readableBytes();
        if (readable == 0) {
            return;
        }
        int start = in.readerIndex();
        if (readable < V2_SIGNATURE.length) {
            if (isPrefixMatch(in, start, V2_SIGNATURE)) {
                return;
            }
            passThrough(context, in, out);
            return;
        }
        if (!matches(in, start, V2_SIGNATURE)) {
            passThrough(context, in, out);
            return;
        }
        if (!this.trustedProxyPeer) {
            reject(context, in, "PROXY protocol header from untrusted peer " + this.proxyPeer);
            return;
        }
        decodeV2(context, in, out);
    }

    private void decodeV2(ChannelHandlerContext context, ByteBuf in, List<Object> out) {
        int start = in.readerIndex();
        if (in.readableBytes() < V2_HEADER_PREFIX_BYTES) {
            return;
        }
        int versionCommand = in.getUnsignedByte(start + 12);
        int version = versionCommand >>> 4;
        int command = versionCommand & 0x0F;
        if (version != V2_VERSION || (command != V2_COMMAND_LOCAL && command != V2_COMMAND_PROXY)) {
            reject(context, in, "invalid PROXY v2 version or command");
            return;
        }
        int familyProtocol = in.getUnsignedByte(start + 13);
        int payloadLength = in.getUnsignedShort(start + 14);
        int headerLength = V2_HEADER_PREFIX_BYTES + payloadLength;
        if (in.readableBytes() < headerLength) {
            return;
        }
        if (command == V2_COMMAND_PROXY) {
            int family = familyProtocol >>> 4;
            if (family == V2_FAMILY_INET || family == V2_FAMILY_INET6) {
                int addressLength = family == V2_FAMILY_INET ? 4 : 16;
                int requiredAddressBytes = addressLength * 2 + 4;
                if (payloadLength < requiredAddressBytes) {
                    reject(context, in, "truncated PROXY v2 address block");
                    return;
                }
                byte[] sourceBytes = new byte[addressLength];
                in.getBytes(start + V2_HEADER_PREFIX_BYTES, sourceBytes);
                int sourcePort = in.getUnsignedShort(start + V2_HEADER_PREFIX_BYTES + addressLength * 2);
                applyForwardedAddress(sourceBytes, sourcePort);
            } else if (family != V2_FAMILY_UNSPEC && family != V2_FAMILY_UNIX) {
                reject(context, in, "unsupported PROXY v2 address family");
                return;
            }
        }
        in.skipBytes(headerLength);
        finishHeader(context, in, out);
    }

    private void applyForwardedAddress(byte[] sourceBytes, int sourcePort) {
        InetAddress source = addressFromBytes(sourceBytes);
        InetAddress normalized = TrustedProxySet.normalize(source);
        int port = sourcePort > 0 ? sourcePort : this.proxyPeer.getPort();
        InetSocketAddress forwarded = new InetSocketAddress(normalized, port);
        this.forwardedAddressSink.accept(forwarded);
        if (this.logForwardedAddresses) {
            Bandwidthoptimizer.LOGGER.info(
                    "[ProxyProtocol] Forwarded backend connection address {} -> {}",
                    this.proxyPeer,
                    forwarded
            );
        }
    }

    private void passThrough(ChannelHandlerContext context, ByteBuf in, List<Object> out) {
        finishHeader(context, in, out);
    }

    private void finishHeader(ChannelHandlerContext context, ByteBuf in, List<Object> out) {
        decided = true;
        removeSelf(context);
        if (in.isReadable()) {
            out.add(in.readRetainedSlice(in.readableBytes()));
        }
    }

    private void removeSelf(ChannelHandlerContext context) {
        if (context.pipeline().context(this) != null) {
            context.pipeline().remove(this);
        }
    }

    private void reject(ChannelHandlerContext context, ByteBuf in, String reason) {
        decided = true;
        in.skipBytes(in.readableBytes());
        Bandwidthoptimizer.LOGGER.warn("[ProxyProtocol] Rejected connection from {}: {}", this.proxyPeer, reason);
        context.close();
    }

    private static InetAddress addressFromBytes(byte[] bytes) {
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static boolean matches(ByteBuf in, int start, byte[] pattern) {
        for (int index = 0; index < pattern.length; index++) {
            if (in.getByte(start + index) != pattern[index]) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPrefixMatch(ByteBuf in, int start, byte[] pattern) {
        int readable = in.readableBytes();
        int compare = Math.min(readable, pattern.length);
        for (int index = 0; index < compare; index++) {
            if (in.getByte(start + index) != pattern[index]) {
                return false;
            }
        }
        return true;
    }
}
