import java.lang.reflect.Method;

class QuerySemantics {
    static void sink(String text) { System.out.println(text); }

    void ordinary(String input) {
        Audit.log(input.toString());
        sink("fixed SQL text");
    }

    void positive(String input) {
        sink(input);
    }

    void reflective(String className, String methodName) throws Exception {
        Class<?> type = Class.forName(className);
        Method method = type.getMethod(methodName);
        method.invoke(null);
    }

    static void target() { }
}
