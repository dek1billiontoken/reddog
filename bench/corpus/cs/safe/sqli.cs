using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class UsersController : Controller
{
    private readonly SqlConnection _db;

    public IActionResult Show()
    {
        string id = Request.Query["id"];
        var cmd = new SqlCommand("SELECT name FROM users WHERE id = @id", _db);
        cmd.Parameters.AddWithValue("@id", id);
        return Ok(cmd.ExecuteScalar());
    }
}
