using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

public class PreviewController : Controller
{
    private static readonly HttpClient Client = new();
    private static readonly Dictionary<string, string> Feeds = new() { ["news"] = "https://feeds.example.com/news.xml" };

    public async Task<IActionResult> Preview()
    {
        if (!Feeds.TryGetValue(Request.Query["feed"], out var target)) return NotFound();
        var body = await Client.GetStringAsync(target);
        return Content(body, "text/plain");
    }
}
