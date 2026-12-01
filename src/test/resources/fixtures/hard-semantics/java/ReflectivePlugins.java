class ReflectivePlugins {
    static void sink(String command) { }
    public static void plugin(String input) { sink(input); }
    static void configured(String className, String methodName, String input) throws Exception {
        Class<?> type = Class.forName(className);
        type.getMethod(methodName, String.class).invoke(null, input);
    }
    static void literal(String input) throws Exception {
        ReflectivePlugins.class.getMethod("plugin", String.class).invoke(null, input);
    }
    static void unrelated(String input) { System.out.println(input); }
}
