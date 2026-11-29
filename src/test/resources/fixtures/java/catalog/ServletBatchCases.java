package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ServletBatchCases extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String sql = "SELECT * FROM users WHERE name='" + request.getQueryString() + "'";
        java.sql.Statement statement = getStatement();
        statement.addBatch(sql);
        String reflected = request.getParameterMap().get("name")[0];
        response.getWriter().println(reflected);
    }

    private java.sql.Statement getStatement() { return null; }
}
