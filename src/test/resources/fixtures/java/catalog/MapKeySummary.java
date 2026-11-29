package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class MapKeySummary extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String[] inputs = request.getParameterValues("input");
        String input = inputs[0];
        java.util.Map<String, String> values = new java.util.HashMap<String, String>();
        values.put("tainted", input);
        values.put("safe", "constant");
        java.sql.Statement statement = getStatement();
        statement.execute(values.get("tainted"));
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        java.util.Map<String, String> values = new java.util.HashMap<String, String>();
        values.put("tainted", input);
        values.put("safe", "constant");
        java.sql.Statement statement = getStatement();
        statement.execute(values.get("safe"));
    }

    public void doPut(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        java.util.Map<Object, String> values = new java.util.HashMap<Object, String>();
        values.put('x', input);
        java.sql.Statement statement = getStatement();
        statement.execute(values.get("x"));
    }

    private java.sql.Statement getStatement() { return null; }
}
