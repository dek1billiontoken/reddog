using System.Web;

public partial class Search : System.Web.UI.Page
{
    protected void Page_Load(object sender, System.EventArgs e)
    {
        string q = HttpUtility.HtmlEncode(Request.QueryString["q"]);
        Response.Write("<h1>Results for " + q + "</h1>");
    }
}
