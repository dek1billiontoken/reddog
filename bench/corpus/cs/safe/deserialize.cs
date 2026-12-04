using System.Text.Json;
using Microsoft.AspNetCore.Mvc;

public class StateController : Controller
{
    public record Session(string User);

    public IActionResult Restore()
    {
        string state = Request.Form["state"];
        var session = JsonSerializer.Deserialize<Session>(state);
        return Ok(session?.User?.Length ?? 0);
    }
}
