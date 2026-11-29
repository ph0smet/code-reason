package benchmark.selectors;

class SelectorCases {
    void relay(String input) {
        consume("safe", input);
    }

    static void consume(String left, String right) {}

    void duplicateCalls() { consume("one", "safe"); consume("two", "safe"); }
}

class OtherSelectorCases {
    void relay(String input) { System.out.println(input); }
}
