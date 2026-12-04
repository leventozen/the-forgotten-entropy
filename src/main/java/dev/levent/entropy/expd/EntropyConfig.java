package dev.levent.entropy.expd;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration-driven entropy selection settings for Experiment D.
 */
public final class EntropyConfig {

    public static final String KEY_SECURE_ENABLED = "entropy.secure.enabled";
    public static final String KEY_PROVIDER_ALGORITHM = "entropy.secure.algorithm";
    public static final String KEY_PROVIDER_NAME = "entropy.secure.provider";

    private final Map<String, String> properties;

    public EntropyConfig(Map<String, String> properties) {
        this.properties = Collections.unmodifiableMap(new LinkedHashMap<>(properties));
    }

    public static EntropyConfig of(String key, String value) {
        Map<String, String> map = new LinkedHashMap<>();
        map.put(key, value);
        return new EntropyConfig(map);
    }

    public boolean containsKey(String key) {
        return properties.containsKey(key);
    }

    public String get(String key) {
        return properties.get(key);
    }

    public Map<String, String> asMap() {
        return properties;
    }
}
