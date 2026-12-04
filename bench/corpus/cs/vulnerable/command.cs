using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class PingController : Controller
{
    public IActionResult Ping()
    {
        string host = Request.Query["host"];
        var proc = Process.Start("cmd.exe", "/c ping -n 1 " + host);
        proc.WaitForExit();
        return Ok(proc.ExitCode);
    }
}
