using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FilesController : Controller
{
    private static readonly string Root = Path.GetFullPath("/srv/uploads");

    public IActionResult Get()
    {
        string name = Request.Query["name"];
        var target = Path.GetFullPath(Path.Combine(Root, name));
        if (!target.StartsWith(Root + Path.DirectorySeparatorChar)) return BadRequest();
        var data = System.IO.File.ReadAllBytes(target);
        return File(data, "application/octet-stream");
    }
}
