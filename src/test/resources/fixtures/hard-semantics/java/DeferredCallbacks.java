import java.util.function.Consumer;
class DeferredCallbacks {
    static Runnable pending;
    static void sink(String command) { }
    static void saveOnly(String input) {
        pending = () -> sink(input);
    }
    static void deferred(String input) {
        ExternalQueue.submit(() -> sink(input));
    }
    static void methodReference(String input) {
        ExternalQueue.submitConsumer(DeferredCallbacks::sink, input);
    }
    static void invokeNow(String input) {
        Consumer<String> action = DeferredCallbacks::sink;
        action.accept(input);
    }
}
