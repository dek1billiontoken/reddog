using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

public class PingController : Controller
{
    private static readonly Regex Host = new("^[a-zA-Z0-9.-]{1,253}$");

    public IActionResult Ping()
    {
        string host = Request.Query["host"];
        if (host is null || !Host.IsMatch(host)) return BadRequest();
        var info = new ProcessStartInfo("ping") { UseShellExecute = false };
        info.ArgumentList.Add("-n");
        info.ArgumentList.Add("1");
        info.ArgumentList.Add(host);
        var proc = Process.Start(info);
        proc.WaitForExit();
        return Ok(proc.ExitCode);
    }
}
