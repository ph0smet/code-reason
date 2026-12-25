package navigation;
import java.util.List;

public class Entry {
    public static void route(List<String> values, Factory factory) {
        Relay.forward(values, factory.create(), null);
    }
    public static void unrelated() { System.out.println("ordinary external call"); }
    public static void direct() { Sink.alpha(); }
}
