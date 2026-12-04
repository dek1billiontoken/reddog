using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FilesController : Controller
{
    public IActionResult Get()
    {
        string name = Request.Query["name"];
        var data = System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", name));
        return File(data, "application/octet-stream");
    }
}
