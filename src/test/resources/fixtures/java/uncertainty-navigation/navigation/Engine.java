package navigation;
import java.util.List;

interface Engine<T> { void run(List<T> values); }
interface Factory { <T> Engine<T> create(); }
class Alpha<T> implements Engine<T> {
    public void run(List<T> values) { Sink.alpha(); }
}
class Beta<T> implements Engine<T> {
    public void run(List<T> values) { Sink.beta(); }
}
class AlphaFactory implements Factory {
    public <T> Engine<T> create() { return new Alpha<>(); }
}
class BetaFactory implements Factory {
    public <T> Engine<T> create() { return new Beta<>(); }
}
