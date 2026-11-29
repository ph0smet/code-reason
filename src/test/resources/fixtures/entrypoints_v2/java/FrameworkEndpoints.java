package benchmark.entrypoints;

import org.springframework.web.bind.annotation.*;
import javax.servlet.http.*;
import javax.ws.rs.*;

@RestController
@RequestMapping("/api")
class SpringEndpoints {
    @GetMapping("/items/{id}")
    public String item(@PathVariable String id) { return id; }

    @RequestMapping(path = "/upload", method = RequestMethod.POST)
    public String upload(@RequestBody String body) { return body; }

    @CustomHook
    public void custom(String input) {}
}

@Path("/v1")
class ResourceEndpoints {
    @GET
    @Path("/health")
    public String health() { return "ok"; }
}

class ServletEndpoints extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) {}
}

class NotAServlet {
    public void doGet(HttpServletRequest request) {}

    @GetMapping("/fake")
    public String fake() { return "no"; }
}
