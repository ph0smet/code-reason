interface Encoder { String encode(String input); }
class PassThrough implements Encoder {
    public String encode(String input) { return input; }
}
class FixedEncoder implements Encoder {
    public String encode(String input) { return "fixed"; }
}
class DispatchHandlers {
    static void execute(String command) { }
    static void process(String input, boolean raw) {
        Encoder encoder = raw ? new PassThrough() : new FixedEncoder();
        execute(encoder.encode(input));
    }
    static void fixed(String input) {
        Encoder encoder = new FixedEncoder();
        execute(encoder.encode(input));
    }
    static void injected(String input, Encoder encoder) {
        execute(encoder.encode(input));
    }
}
class UnrelatedLogger {
    static String encode(String input) { return "unrelated"; }
}
