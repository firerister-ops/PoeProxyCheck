using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;

namespace PoeProxyCheck;

internal sealed record Endpoint(int Game, string Name, string Host, int Port, string? HttpsPath, bool PatchHandshake = false);

internal static class EndpointCatalog
{
    public static Endpoint[] Load()
    {
        using Stream data = Assembly.GetExecutingAssembly().GetManifestResourceStream("PoeProxyCheck.endpoints.json")
            ?? throw new InvalidOperationException("Каталог узлов отсутствует.");
        return JsonSerializer.Deserialize<Endpoint[]>(data)
            ?? throw new InvalidOperationException("Каталог узлов пуст.");
    }
}

internal sealed record ProxyAddress(string Host, int Port, byte[]? Username, byte[]? Password)
{
    public static bool TryParse(string input, [NotNullWhen(true)] out ProxyAddress? value)
    {
        string text = input.Trim();
        if (text.Contains("://", StringComparison.Ordinal))
            return TryParseUri(text, requirePort: false, out value);

        return TryParseUri($"socks5://{text}", requirePort: true, out value)
            || TryParseFields(text, out value);
    }

    private static bool TryParseUri(string text, bool requirePort, [NotNullWhen(true)] out ProxyAddress? value)
    {
        value = null;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("socks5" or "socks5h")
            || string.IsNullOrEmpty(uri.Host)
            || uri.Port == 0
            || (requirePort && uri.Port < 0)
            || uri.AbsolutePath is not ("" or "/")
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0)
            return false;

        var address = new ProxyAddress(uri.IdnHost.Trim('[', ']'), uri.Port < 0 ? 1080 : uri.Port, null, null);
        if (uri.UserInfo.Length == 0)
        {
            value = address;
            return true;
        }

        string[] fields = uri.UserInfo.Split(':', 2);
        return fields.Length == 2 && TryWithCredentials(address,
            Uri.UnescapeDataString(fields[0]), Uri.UnescapeDataString(fields[1]), out value);
    }

    private static bool TryParseFields(string text, [NotNullWhen(true)] out ProxyAddress? value)
    {
        value = null;
        int hostEnd = text.StartsWith('[') ? text.IndexOf(']') + 1 : text.IndexOf(':');
        if (hostEnd < 1 || hostEnd >= text.Length || text[hostEnd] != ':')
            return false;

        int portEnd = text.IndexOf(':', hostEnd + 1);
        if (portEnd < 0 || !TryParseUri($"socks5://{text[..portEnd]}", requirePort: true, out var address)
            || address.Username is not null)
            return false;

        string[] fields = text[(portEnd + 1)..].Split(':', 2);
        return fields.Length == 2 && TryWithCredentials(address, fields[0], fields[1], out value);
    }

    private static bool TryWithCredentials(ProxyAddress address, string login, string secret,
        [NotNullWhen(true)] out ProxyAddress? value)
    {
        value = null;
        byte[] username = Encoding.UTF8.GetBytes(login);
        byte[] password = Encoding.UTF8.GetBytes(secret);
        if (username.Length is 0 or > 255 || password.Length is 0 or > 255)
            return false;

        value = address with { Username = username, Password = password };
        return true;
    }
}

internal enum ProbeState
{
    Pending,
    Success,
    Response,
    Failure,
}

internal sealed record ProbeResult(int? LatencyMs, string Message, ProbeState State);

internal static class ProxyProbe
{
    public static async Task<ProbeResult> MeasureAsync(ProxyAddress proxy, Endpoint target, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        CancellationToken token = timeout.Token;

        try
        {
            using var client = new TcpClient();
            try
            {
                await client.ConnectAsync(proxy.Host, proxy.Port, token);
            }
            catch (SocketException error)
            {
                return Failure($"Прокси: {error.SocketErrorCode}");
            }

            await using NetworkStream stream = client.GetStream();
            await AuthenticateAsync(stream, proxy, token);
            var timer = Stopwatch.StartNew();
            await ConnectAsync(stream, target, token);

            if (target.PatchHandshake)
            {
                await stream.WriteAsync(new byte[] { 1, 6 }, token);
                var header = new byte[35];
                await stream.ReadExactlyAsync(header, token);
                if (header[0] != 2 || header[^1] == 0)
                    throw new SocksException("Неизвестный ответ обновлятора");

                var cdnAddress = new byte[header[^1] * 2];
                await stream.ReadExactlyAsync(cdnAddress, token);
                if (!Uri.TryCreate(Encoding.Unicode.GetString(cdnAddress), UriKind.Absolute, out _))
                    throw new SocksException("Обновлятор не вернул адрес CDN");

                return new ProbeResult(Milliseconds(timer), "Обновлятор ответил", ProbeState.Success);
            }

            if (target.HttpsPath is null)
                return new ProbeResult(Milliseconds(timer), "TCP доступен", ProbeState.Success);

            int status = await ReadHttpStatusAsync(stream, target, token);
            return new ProbeResult(Milliseconds(timer), $"HTTP {status}",
                status is >= 200 and < 400 ? ProbeState.Success : ProbeState.Response);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failure("Тайм-аут");
        }
        catch (AuthenticationException)
        {
            return Failure("Ошибка TLS");
        }
        catch (SocksException error)
        {
            return Failure(error.Message);
        }
        catch (IOException)
        {
            return Failure("Соединение прервано");
        }
    }

    private static int Milliseconds(Stopwatch timer) => (int)Math.Ceiling(timer.Elapsed.TotalMilliseconds);

    private static ProbeResult Failure(string message) => new(null, message, ProbeState.Failure);

    private static async Task AuthenticateAsync(Stream stream, ProxyAddress proxy, CancellationToken token)
    {
        byte method = proxy.Username is null ? (byte)0 : (byte)2;
        await stream.WriteAsync(new byte[] { 5, 1, method }, token);
        var response = new byte[2];
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != 5)
            throw new SocksException("Некорректный ответ SOCKS5");
        if (response[1] != method)
            throw new SocksException(method == 0 ? "Прокси требует пароль" : "Прокси отклонил способ входа");

        if (proxy.Username is not { } username || proxy.Password is not { } password)
            return;

        var request = new byte[3 + username.Length + password.Length];
        request[0] = 1;
        request[1] = (byte)username.Length;
        username.CopyTo(request, 2);
        request[2 + username.Length] = (byte)password.Length;
        password.CopyTo(request, 3 + username.Length);
        await stream.WriteAsync(request, token);
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != 1 || response[1] != 0)
            throw new SocksException("Прокси отклонил логин или пароль");
    }

    private static async Task ConnectAsync(Stream stream, Endpoint target, CancellationToken token)
    {
        byte[] host = Encoding.ASCII.GetBytes(target.Host);
        var request = new byte[7 + host.Length];
        request[0] = 5;
        request[1] = 1;
        request[3] = 3;
        request[4] = (byte)host.Length;
        host.CopyTo(request, 5);
        request[^2] = (byte)(target.Port >> 8);
        request[^1] = (byte)target.Port;
        await stream.WriteAsync(request, token);

        var response = new byte[4];
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != 5)
            throw new SocksException("Некорректный ответ SOCKS5");
        if (response[1] != 0)
            throw new SocksException(response[1] switch
            {
                2 => "Запрещено прокси",
                3 => "Сеть недоступна",
                4 => "Узел недоступен",
                5 => "Узел отклонил TCP",
                6 => "Истёк TTL",
                _ => $"Ответ SOCKS5 {response[1]}",
            });

        int addressLength = response[3] switch
        {
            1 => 4,
            3 => await ReadLengthAsync(stream, token),
            4 => 16,
            _ => throw new SocksException("Неизвестный тип адреса SOCKS5"),
        };
        await stream.ReadExactlyAsync(new byte[addressLength + 2], token);
    }

    private static async Task<int> ReadLengthAsync(Stream stream, CancellationToken token)
    {
        var length = new byte[1];
        await stream.ReadExactlyAsync(length, token);
        return length[0];
    }

    private static async Task<int> ReadHttpStatusAsync(Stream stream, Endpoint target, CancellationToken token)
    {
        await using var secure = new SslStream(stream, leaveInnerStreamOpen: true);
        await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = target.Host }, token);

        string request = $"HEAD {target.HttpsPath} HTTP/1.1\r\nHost: {target.Host}\r\nConnection: close\r\n\r\n";
        await secure.WriteAsync(Encoding.ASCII.GetBytes(request), token);
        using var reader = new StreamReader(secure, Encoding.ASCII, leaveOpen: true);
        string? statusLine = await reader.ReadLineAsync(token);
        var fields = statusLine?.Split(' ', 3);
        if (fields is not { Length: >= 2 } || !fields[0].StartsWith("HTTP/", StringComparison.Ordinal)
            || !int.TryParse(fields[1], out int status) || status is < 100 or > 599)
            throw new SocksException("Некорректный ответ HTTP");

        return status;
    }

    private sealed class SocksException(string message) : IOException(message);
}
