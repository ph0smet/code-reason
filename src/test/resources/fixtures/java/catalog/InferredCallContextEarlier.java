package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class InferredCallContextEarlier extends HttpServlet {
    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String query = request.getQueryString();
        String part = query.substring(1);
        String decoded = java.net.URLDecoder.decode(part, "UTF-8");
        response.getWriter().write(decoded.toCharArray());
    }
}
