import java.net.URLDecoder;

class Returns {
    static String tainted(String input) throws Exception {
        return URLDecoder.decode(input, "UTF-8");
    }

    static String repeated(String input) throws Exception {
        String tainted = URLDecoder.decode(input, "UTF-8");
        return URLDecoder.decode("fixed", "UTF-8");
    }

    static String clean() throws Exception {
        return URLDecoder.decode("fixed", "UTF-8");
    }
}
