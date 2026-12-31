package com.PinkCats.bandwidthoptimizer.proxy;

import com.PinkCats.bandwidthoptimizer.Bandwidthoptimizer;

import java.util.List;

public final class ProxyProtocolRuntimeConfig {

    public record State(boolean enabled, TrustedProxySet trustedProxies, boolean logForwardedAddresses) {
        public static final State DISABLED = new State(false, TrustedProxySet.EMPTY, false);
    }

    private static volatile State state = State.DISABLED;

    private ProxyProtocolRuntimeConfig() {
    }

    public static void update(boolean proxyProtocolEnabled,
                              List<? extends String> trustedProxyIps,
                              boolean logForwarded) {
        TrustedProxySet trustedProxies = TrustedProxySet.parse(
                trustedProxyIps,
                entry -> Bandwidthoptimizer.LOGGER.warn(
                        "[ProxyProtocol] Ignored invalid trusted proxy IP '{}'", entry)
        );
        state = new State(proxyProtocolEnabled, trustedProxies, logForwarded);
        if (proxyProtocolEnabled) {
            Bandwidthoptimizer.LOGGER.info(
                    "[ProxyProtocol] Enabled; trusted proxies={}, log_forwarded_addresses={}",
                    trustedProxies,
                    logForwarded
            );
        }
    }

    public static State snapshot() {
        return state;
    }
}
