package navigation;

class Sink {
    static void alpha() { System.out.print("alpha "); }
    static void beta() { System.out.print("beta "); }
    static void wrongOverload() {}
    static void wrongType() {}
    static void unrelatedOwner() {}
    static String left(String text) { return "left:" + text; }
    static String right(String text) { return "right:" + text; }
}
