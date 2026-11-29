# Framework entrypoints and overrides

`reason_find_entry_points` returns candidate HTTP handlers and CLI `main` functions from the current CPG. Each result includes a current-analysis `functionId`, declaration location, framework, route, HTTP method, and parameter source hints. `reason_find_call_paths` uses these entries as its default starting functions.

The built-in HTTP rules recognize:

| Language | Framework | Rule |
| --- | --- | --- |
| Java | Spring MVC | `@Controller` or `@RestController` class with a mapping annotation on a method; class and method paths are joined. |
| Java | Servlet | `doGet`, `doPost`, `doPut`, `doDelete`, `doPatch`, or `service` on an `HttpServlet` subclass with a request parameter. |
| Java | JAX-RS | HTTP verb annotation on a method with a class or method `@Path`. |
| Python | Flask | `@...route` decorator in a project containing a Flask or Blueprint constructor. |
| Python | FastAPI | HTTP verb or `api_route` decorator in a project containing a FastAPI or APIRouter constructor. |
| Python | Django | First `request` parameter in `views.py` or a `views/` directory, or a typed `HttpRequest` parameter. |

The CPG version used here can leave Java annotation objects empty. Detection reads annotation prefixes retained in the parsed declaration code, including multiline annotation arguments. Python route decorators come from CPG annotations. These rules are intentionally bounded heuristics: dynamic route registration, imported application objects without a constructor in the analyzed project, annotation aliases, and Django URL configuration may need an override. Flask Blueprint and FastAPI APIRouter registration prefixes are not composed into `route`; those values are the decorator's local route. Django's `views.py` convention can also include helpers; exclude them explicitly if they appear.

## Configure exact overrides

Pass `entryPointOverrides` to `reason_analyze_project` to apply them to later entrypoint and default-source call-path queries for that analysis:

```json
{
  "path": "/absolute/path/to/project",
  "entryPointOverrides": [
    {
      "functionName": "com.acme.WebhookHandler.receive",
      "framework": "custom",
      "httpMethod": "POST",
      "route": "/webhook"
    },
    {
      "action": "exclude",
      "functionName": "com.acme.InternalController.testOnly"
    }
  ]
}
```

`action` defaults to `include`. An included function defaults to `type: "http_handler"`, `framework: "custom"`, and `httpMethod: "ANY"` when it was not already detected. An include can also replace metadata on a detected function. An exclusion removes it from the detected set. Overrides must select one function by exact qualified or simple name, or by `file` plus declaration `line`; supply both to resolve an ambiguous name. Missing and ambiguous selections return an error with candidates, so an override cannot silently affect several functions.

For one query, `reason_find_entry_points` accepts additional `overrides`, and `reason_find_call_paths` accepts `entryPointOverrides` in default-source mode. Query overrides run after project overrides. Reanalyzing a project resets project overrides. Function IDs are valid only for the current analysis; use names or file and line in reusable configuration.
