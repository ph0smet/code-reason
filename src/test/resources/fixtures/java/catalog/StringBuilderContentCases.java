package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class StringBuilderContentCases extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        StringBuilder builder = new StringBuilder(input);
        String output = builder.append("_suffix").toString();
        response.getWriter().println(output);
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        StringBuilder builder = new StringBuilder(input);
        builder.append(" safe suffix");
        builder.replace(builder.length() - "suffix".length(), builder.length(), "finish");
        response.getWriter().println(builder.toString());
    }

    public void doPut(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        StringBuilder builder = new StringBuilder(input);
        builder.setLength(0);
        response.getWriter().println(builder.toString());
    }
}
