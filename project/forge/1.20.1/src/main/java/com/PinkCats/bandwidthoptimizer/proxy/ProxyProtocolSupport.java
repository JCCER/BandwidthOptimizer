package com.PinkCats.bandwidthoptimizer.proxy;

import io.netty.channel.Channel;
import io.netty.channel.ChannelPipeline;
import net.minecraft.network.Connection;
import net.minecraft.network.protocol.PacketFlow;

import java.net.InetSocketAddress;

public final class ProxyProtocolSupport {

    private ProxyProtocolSupport() {
    }

    public static void install(Connection connection, Channel channel) {
        if (connection == null || channel == null) {
            return;
        }
        if (connection.getReceiving() != PacketFlow.SERVERBOUND) {
            return;
        }
        ProxyProtocolRuntimeConfig.State state = ProxyProtocolRuntimeConfig.snapshot();
        if (!state.enabled()) {
            return;
        }
        if (!(channel.remoteAddress() instanceof InetSocketAddress proxyPeer)) {
            return;
        }
        ChannelPipeline pipeline = channel.pipeline();
        if (pipeline.get(ProxyProtocolDecoder.HANDLER_NAME) != null) {
            return;
        }
        if (!(connection instanceof RealAddressAccess realAddressAccess)) {
            return;
        }
        pipeline.addFirst(
                ProxyProtocolDecoder.HANDLER_NAME,
                new ProxyProtocolDecoder(
                        proxyPeer,
                        state.trustedProxies(),
                        state.logForwardedAddresses(),
                        realAddressAccess::bandwidthoptimizer$setRemoteAddress
                )
        );
    }
}
