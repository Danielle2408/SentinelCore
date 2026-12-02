if (-not ('SentinelLocalHttpServer' -as [type])) {
    $source = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

public sealed class SentinelLocalHttpServer : IDisposable
{
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly Dictionary<string, Tuple<string, byte[]>> routes = new Dictionary<string, Tuple<string, byte[]>>(StringComparer.Ordinal);
    private readonly string logPath;
    private Thread worker;
    private volatile bool stopping;
    public Uri BaseUri { get; private set; }

    public SentinelLocalHttpServer(string requestLogPath) { logPath = requestLogPath; }

    public void AddRoute(string path, string contentType, string body)
    {
        if (worker != null) throw new InvalidOperationException("Routes are fixed after start.");
        if (String.IsNullOrWhiteSpace(path) || path[0] != '/' || path.Contains("\r") || path.Contains("\n"))
            throw new ArgumentException("Invalid local route.", "path");
        routes[path] = Tuple.Create(contentType, Encoding.UTF8.GetBytes(body));
    }

    public void Start()
    {
        listener.Start(8);
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        BaseUri = new Uri("http://127.0.0.1:" + port.ToString() + "/");
        worker = new Thread(Serve) { IsBackground = true, Name = "SentinelCore local test web server" };
        worker.Start();
    }

    private void Serve()
    {
        while (!stopping)
        {
            TcpClient client = null;
            try
            {
                client = listener.AcceptTcpClient();
                client.ReceiveTimeout = 4000;
                using (client)
                using (NetworkStream stream = client.GetStream())
                using (StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true))
                {
                    string requestLine = reader.ReadLine();
                    if (String.IsNullOrWhiteSpace(requestLine)) continue;
                    string[] parts = requestLine.Split(' ');
                    string path = parts.Length >= 2 ? parts[1].Split('?')[0] : "/";
                    string header;
                    do { header = reader.ReadLine(); } while (!String.IsNullOrEmpty(header));
                    Tuple<string, byte[]> route;
                    int status = routes.TryGetValue(path, out route) ? 200 : 404;
                    File.AppendAllText(logPath, DateTime.UtcNow.ToString("O") + " " +
                        (status == 200 ? path : "UNKNOWN_ROUTE") + Environment.NewLine, Encoding.UTF8);
                    byte[] body = status == 200 ? route.Item2 : Encoding.UTF8.GetBytes("Not found");
                    string mime = status == 200 ? route.Item1 : "text/plain; charset=utf-8";
                    byte[] responseHeader = Encoding.ASCII.GetBytes("HTTP/1.1 " + status.ToString() + (status == 200 ? " OK" : " Not Found") +
                        "\r\nContent-Type: " + mime + "\r\nContent-Length: " + body.Length.ToString() +
                        "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
                    stream.Write(responseHeader, 0, responseHeader.Length);
                    stream.Write(body, 0, body.Length);
                }
            }
            catch (SocketException) { if (!stopping) Thread.Sleep(50); }
            catch (ObjectDisposedException) { if (!stopping) Thread.Sleep(50); }
            catch (IOException) { }
        }
    }

    public void Dispose()
    {
        stopping = true;
        listener.Stop();
        if (worker != null && worker.IsAlive) worker.Join(1000);
    }
}
'@
    Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
}
