package navigation;
import java.util.List;

class Progress {}
class Relay {
    static <T> void forward(List<T> values, Engine<T> engine, Progress progress) { engine.run(values); }
    static <T> void forward(List<T> values, Engine<T> engine, int flags) { Sink.wrongOverload(); }
    static <T> void forward(List<T> values, String text, Progress progress) { Sink.wrongType(); }
}
class Separate {
    static <T> void forward(List<T> values, Engine<T> engine, Progress progress) { Sink.unrelatedOwner(); }
}
