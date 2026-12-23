package navigation.container;

import java.util.Map;
import navigation.adapters.GenericAdapter;

public class MapLike {
    public static final class MapWriter<K, V> {
        private final GenericAdapter<K> adapter;

        public MapWriter(GenericAdapter<K> adapter) {
            this.adapter = adapter;
        }

        public String encode(Map.Entry<K, V> item) {
            return adapter.format(item.getKey());
        }

        public String encodeOverload(Map.Entry<K, V> item) {
            return adapter.ambiguous(item.getKey());
        }

        public String encodeVirtual(Map.Entry<K, V> item) {
            return adapter.virtual(item.getKey());
        }
    }
}
