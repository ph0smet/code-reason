package navigation;
import java.util.List;
import java.util.function.Function;

class Formatter {
    private final Function<String, String> action;
    Formatter(Function<String, String> action) { this.action = action; }
    String entry(List<String> values) { return format(values, null); }
    private <T> String format(List<T> values, Progress progress) { return action.apply("text"); }
    static String fromList(List<String> values) { return pick(values.get(0)); }
    private static String pick(String value) { return Sink.left(value); }
    private static String pick(int value) { return Sink.right("integer"); }
}
