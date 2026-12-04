using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

public class StateController : Controller
{
    public IActionResult Restore()
    {
        string state = Request.Form["state"];
        var formatter = new BinaryFormatter();
        var session = formatter.Deserialize(new MemoryStream(Convert.FromBase64String(state)));
        return Ok(session.GetHashCode());
    }
}
