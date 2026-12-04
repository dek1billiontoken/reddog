using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

public class PreviewController : Controller
{
    private static readonly HttpClient Client = new();

    public async Task<IActionResult> Preview()
    {
        string url = Request.Query["url"];
        var body = await Client.GetStringAsync(url);
        return Content(body, "text/plain");
    }
}
