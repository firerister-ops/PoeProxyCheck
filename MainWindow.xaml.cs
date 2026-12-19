using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Data;
using System.Windows.Interop;

namespace PoeProxyCheck;

public partial class MainWindow : Window
{
    private readonly List<ProbeRow> rows = EndpointCatalog.Load().Select(endpoint => new ProbeRow(endpoint)).ToList();
    private ICollectionView? view;
    private CancellationTokenSource? activeRun;

    public MainWindow()
    {
        InitializeComponent();
        view = CollectionViewSource.GetDefaultView(rows);
        view.Filter = item => item is ProbeRow row && MatchesGameFilter(row);
        EndpointTable.ItemsSource = view;
        DataObject.AddPastingHandler(ProxyUrl, PasteProxy);
        Loaded += (_, _) => ProxyUrl.Focus();
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        int enabled = 1;
        _ = DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, 20, ref enabled, sizeof(int));
    }

    protected override void OnClosed(EventArgs e)
    {
        activeRun?.Cancel();
        ProxyUrl.Clear();
        base.OnClosed(e);
    }

    private bool MatchesGameFilter(ProbeRow row) =>
        AllGames.IsChecked == true
        || (GameOne.IsChecked == true && row.Target.Game == 1)
        || (GameTwo.IsChecked == true && row.Target.Game == 2);

    private void FilterChanged(object sender, RoutedEventArgs e) => view?.Refresh();

    private async void PasteProxy(object sender, DataObjectPastingEventArgs e)
    {
        if (e.IsDragDrop || e.SourceDataObject.GetData(DataFormats.UnicodeText) is not string link)
            return;

        e.CancelCommand();
        ProxyUrl.Text = link.Trim();
        ProxyUrl.CaretIndex = ProxyUrl.Text.Length;
        await CheckAsync();
    }

    private async void CheckClick(object sender, RoutedEventArgs e) => await CheckAsync();

    private async Task CheckAsync()
    {
        activeRun?.Cancel();
        if (!ProxyAddress.TryParse(ProxyUrl.Text, out var address))
        {
            RunStatus.Text = "Проверьте адрес SOCKS5";
            return;
        }

        using var run = new CancellationTokenSource();
        activeRun = run;
        var selection = rows.Where(MatchesGameFilter).ToArray();
        foreach (var row in selection)
            row.Set(new ProbeResult(null, "Ожидает", ProbeState.Pending));

        int completed = 0;
        RunStatus.Text = $"Проверено 0 из {selection.Length}";

        try
        {
            await Parallel.ForEachAsync(selection, new ParallelOptions
            {
                CancellationToken = run.Token,
                MaxDegreeOfParallelism = 8,
            }, async (row, token) =>
            {
                ProbeResult result = await ProxyProbe.MeasureAsync(address, row.Target, token);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (activeRun != run || run.IsCancellationRequested)
                        return;

                    row.Set(result);
                    RunStatus.Text = $"Проверено {++completed} из {selection.Length}";
                }, System.Windows.Threading.DispatcherPriority.Normal, token);
            });
        }
        catch (OperationCanceledException) when (run.IsCancellationRequested)
        {
        }
        finally
        {
            if (activeRun == run)
                activeRun = null;
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint window, int attribute, ref int value, int size);
}

internal sealed class ProbeRow(Endpoint target) : INotifyPropertyChanged
{
    private ProbeResult value = new(null, "—", ProbeState.Pending);

    public Endpoint Target { get; } = target;
    public string Name => $"PoE {Target.Game} · {Target.Name}";
    public string Address => $"{Target.Host}:{Target.Port}";
    public int? LatencyMs => value.LatencyMs;
    public string Latency => LatencyMs is int milliseconds ? $"{milliseconds} мс" : "—";
    public string Result => value.Message;
    public string State => value.State.ToString();

    public event PropertyChangedEventHandler? PropertyChanged;

    public void Set(ProbeResult result)
    {
        value = result;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    }
}
