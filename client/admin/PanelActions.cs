using System.Runtime.InteropServices;
using System.Text.Json;

namespace BettyAdmin;

// All calls start on the UI thread. Only requests using the SSH channel need
// serialization. An invitation stays available until its dialog closes.
internal sealed class PanelActions
{
    bool managing;
    string? link, qr;

    internal void Clear() => link = qr = null;

    internal async Task<(JsonElement? Value, string? Error)> Manage(Func<Task<string>> request)
    {
        if (managing) return (null, "Дождитесь ответа панели.");
        managing = true;
        try
        {
            var data = JsonSerializer.Deserialize<JsonElement>(await request());
            if (data.TryGetProperty("Link", out var l) && !string.IsNullOrEmpty(l.GetString()))
            {
                link = l.GetString();
                qr = data.TryGetProperty("QR", out var q) ? q.GetString() : null;
            }
            return (data, null);
        }
        finally { managing = false; }
    }

    internal string? Copy(Action<string> copy)
    {
        if (string.IsNullOrEmpty(link)) return "Приглашение уже закрыто.";
        try { copy(link); return null; }
        catch (ExternalException) { return "Буфер обмена занят. Повторите копирование."; }
    }

    internal string? Save(Action<byte[]> save)
    {
        if (string.IsNullOrEmpty(qr)) return "QR-код недоступен.";
        try { save(Convert.FromBase64String(qr)); return null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or ExternalException)
        {
            return "Не удалось сохранить QR-код. Проверьте путь и повторите попытку.";
        }
    }
}
