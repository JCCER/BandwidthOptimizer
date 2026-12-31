package com.PinkCats.bandwidthoptimizer.mixin.minecraft;

import com.PinkCats.bandwidthoptimizer.proxy.ProxyProtocolSupport;
import com.PinkCats.bandwidthoptimizer.proxy.RealAddressAccess;
import io.netty.channel.ChannelHandlerContext;
import net.minecraft.network.Connection;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import java.net.SocketAddress;

@Mixin(Connection.class)
public abstract class ConnectionRealIpMixin implements RealAddressAccess {

    @Shadow
    private SocketAddress address;

    @Inject(method = "channelActive", at = @At("HEAD"))
    private void bandwidthoptimizer$installProxyProtocol(ChannelHandlerContext context, CallbackInfo ci) {
        ProxyProtocolSupport.install((Connection) (Object) this, context.channel());
    }

    @Override
    public void bandwidthoptimizer$setRemoteAddress(SocketAddress address) {
        this.address = address;
    }
}
