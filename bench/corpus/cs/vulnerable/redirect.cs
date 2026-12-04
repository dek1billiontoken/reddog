using Microsoft.AspNetCore.Mvc;

public class LoginController : Controller
{
    public IActionResult Done()
    {
        string next = Request.Query["next"];
        return Redirect(next);
    }
}
