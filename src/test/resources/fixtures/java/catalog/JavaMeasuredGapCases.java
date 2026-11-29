package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class JavaMeasuredGapCases extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getHeader("command");
        String converted = new String(
                org.apache.commons.codec.binary.Base64.decodeBase64(
                        org.apache.commons.codec.binary.Base64.encodeBase64(input.getBytes())));
        Runtime.getRuntime().exec(converted);
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("command");
        String[] arguments = {"sh", "-c", input};
        new ProcessBuilder(arguments).start();
    }

    public void doPut(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("sql");
        org.springframework.jdbc.core.JdbcTemplate jdbc = getJdbc();
        jdbc.queryForMap(input);
    }

    private org.springframework.jdbc.core.JdbcTemplate getJdbc() { return null; }
}
