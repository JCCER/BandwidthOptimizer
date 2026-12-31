package com.PinkCats.bandwidthoptimizer.proxy;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Consumer;

/** Exact trusted proxy IP addresses; entries are numeric literals only and never trigger DNS lookups. */
public final class TrustedProxySet {

    public static final TrustedProxySet EMPTY = new TrustedProxySet(Set.of());

    private final Set<InetAddress> addresses;

    private TrustedProxySet(Set<InetAddress> addresses) {
        this.addresses = addresses;
    }

    public static TrustedProxySet parse(Collection<? extends String> entries) {
        return parse(entries, entry -> { });
    }

    public static TrustedProxySet parse(Collection<? extends String> entries, Consumer<String> invalidEntrySink) {
        if (entries == null || entries.isEmpty()) {
            return EMPTY;
        }
        Set<InetAddress> parsed = new HashSet<>();
        for (String entry : entries) {
            InetAddress address = parseEntry(entry);
            if (address != null) {
                parsed.add(address);
            } else if (invalidEntrySink != null && entry != null && !entry.isBlank()) {
                invalidEntrySink.accept(entry);
            }
        }
        return parsed.isEmpty() ? EMPTY : new TrustedProxySet(Set.copyOf(parsed));
    }

    public boolean isEmpty() {
        return this.addresses.isEmpty();
    }

    public int size() {
        return this.addresses.size();
    }

    public boolean isTrusted(InetSocketAddress peer) {
        InetAddress address = peer == null ? null : peer.getAddress();
        return address != null && this.addresses.contains(normalize(address));
    }

    public static InetAddress normalize(InetAddress address) {
        if (!(address instanceof Inet6Address)) {
            return address;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length != 16) {
            return address;
        }
        for (int index = 0; index < 10; index++) {
            if (bytes[index] != 0) {
                return address;
            }
        }
        if ((bytes[10] & 0xFF) != 0xFF || (bytes[11] & 0xFF) != 0xFF) {
            return address;
        }
        try {
            return InetAddress.getByAddress(new byte[]{bytes[12], bytes[13], bytes[14], bytes[15]});
        } catch (UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    public static InetAddress parseLiteralAddress(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        InetAddress ipv4 = parseIpv4Literal(text);
        if (ipv4 != null) {
            return ipv4;
        }
        if (text.indexOf(':') < 0) {
            return null;
        }
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            boolean allowed = (character >= '0' && character <= '9')
                    || (character >= 'a' && character <= 'f')
                    || (character >= 'A' && character <= 'F')
                    || character == ':'
                    || character == '.';
            if (!allowed) {
                return null;
            }
        }
        try {
            InetAddress parsed = InetAddress.getByName(text);
            return parsed instanceof Inet6Address || parsed instanceof Inet4Address ? parsed : null;
        } catch (UnknownHostException ignored) {
            return null;
        }
    }

    @Override
    public String toString() {
        return this.addresses.toString();
    }

    private static InetAddress parseEntry(String raw) {
        InetAddress address = parseLiteralAddress(raw);
        if (address != null) {
            return normalize(address);
        }
        if (raw == null) {
            return null;
        }
        String text = raw.trim();
        if (text.length() > 2 && text.startsWith("[") && text.endsWith("]")) {
            InetAddress bracketed = parseLiteralAddress(text.substring(1, text.length() - 1).trim());
            return bracketed == null ? null : normalize(bracketed);
        }
        return null;
    }

    private static InetAddress parseIpv4Literal(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] bytes = new byte[4];
        for (int index = 0; index < 4; index++) {
            String part = parts[index];
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            int value = 0;
            for (int charIndex = 0; charIndex < part.length(); charIndex++) {
                char character = part.charAt(charIndex);
                if (character < '0' || character > '9') {
                    return null;
                }
                value = value * 10 + (character - '0');
            }
            if (value > 255) {
                return null;
            }
            bytes[index] = (byte) value;
        }
        try {
            InetAddress address = InetAddress.getByAddress(bytes);
            return address instanceof Inet4Address ? address : null;
        } catch (UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
