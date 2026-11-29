package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ListIndexSummary extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        java.util.List<String> values = new java.util.ArrayList<String>();
        values.add("safe");
        values.add(input);
        values.remove(0);
        String sql = "SELECT * FROM users WHERE name='" + values.get(0) + "'";
        java.sql.Statement statement = getStatement();
        statement.execute(sql);
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        java.util.List<String> values = new java.util.ArrayList<String>();
        values.add(input);
        values.add("safe");
        values.remove(0);
        String sql = "SELECT * FROM users WHERE name='" + values.get(0) + "'";
        java.sql.Statement statement = getStatement();
        statement.execute(sql);
    }

    public void doPut(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        java.util.List<String> values = new java.util.ArrayList<String>();
        values.add(input);
        values = new java.util.ArrayList<String>();
        values.add("safe");
        java.sql.Statement statement = getStatement();
        statement.execute(values.get(0));
    }

    private java.sql.Statement getStatement() { return null; }
}
