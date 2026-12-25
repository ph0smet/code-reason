package navigation;
import java.util.List;

/** Independent compiler/runtime control. Excluded from the static fixture source selection. */
public class Witness {
    public static void main(String[] args) {
        Entry.route(List.of("text"), new AlphaFactory());
        Entry.route(List.of("text"), new BetaFactory());
        System.out.println(new Formatter(Sink::left).entry(List.of("text")));
        System.out.println(new Formatter(Sink::right).entry(List.of("text")));
        System.out.println(Formatter.fromList(List.of("item")));
    }
}
