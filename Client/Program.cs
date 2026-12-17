using Client.Api;
using Client.Authentication;
using Client.Services;
using Client.UI;

string serverUrl = args.Length > 0
    ? args[0]
    : "https://localhost:7281";

if (args.Length > 1 ||
    !Uri.TryCreate(serverUrl, UriKind.Absolute, out Uri? serverUri) ||
    serverUri.Scheme != Uri.UriSchemeHttps ||
    serverUri.UserInfo.Length != 0 ||
    serverUri.Query.Length != 0 ||
    serverUri.Fragment.Length != 0 ||
    serverUri.AbsolutePath != "/" ||
    string.IsNullOrWhiteSpace(serverUri.Host))
{
    Console.WriteLine("Укажите HTTPS-адрес сервера, например https://localhost:7281.");
    return;
}

using var handler = new HttpClientHandler
{
    AllowAutoRedirect = false,
    UseCookies = false
};

using var httpClient = new HttpClient(handler)
{
    BaseAddress = serverUri,
    Timeout = System.Threading.Timeout.InfiniteTimeSpan
};

using var cancellation = new CancellationTokenSource();

ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellation.Cancel();
};

Console.CancelKeyPress += cancelHandler;

var api = new ApiClient(httpClient);
var session = new ClientSession();
var fileTransfer = new FileTransferService(api);
var menu = new ConsoleMenu(api, session, fileTransfer);

try
{
    await menu.RunAsync(cancellation.Token);
}
catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
{
    Console.WriteLine("Работа приложения завершена.");
}
finally
{
    Console.CancelKeyPress -= cancelHandler;
    session.Clear();
}