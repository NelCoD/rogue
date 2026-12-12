"""Windows desktop UI. No automatic capture or journal access."""
from datetime import datetime
import ctypes
import ipaddress
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import diagnostics
from history import History, analyze, explain, reviews, LABEL
import sensor

BG = '#0c111b'
PANEL = '#151e2c'
SOFT = '#202e42'
INK = '#f3f6fd'
MUTED = '#9bacc3'
MINT = '#5de5bd'
BLUE = '#76b4ff'
GOLD = '#ffcb82'
RED = '#ff928c'
FONT = 'Segoe UI'


def text(parent, title, size=10, color=INK, bold=False, **kw):
    return tk.Label(parent, text=title, fg=color, bg=parent.cget('bg'), anchor='w',
                    font=(FONT, size, 'bold' if bold else 'normal'), **kw)


def button(parent, title, action, bg=SOFT, fg=INK, **kw):
    return tk.Button(parent, text=title, command=action, bg=bg, fg=fg, bd=0, cursor='hand2',
                     activebackground=BLUE, activeforeground=BG, disabledforeground=MUTED,
                     font=(FONT, 10, 'bold'), relief='flat', padx=14, pady=8, **kw)


def table(parent, columns, height=8):
    frame = tk.Frame(parent, bg=PANEL)
    frame.pack(fill='both', expand=True)
    view = ttk.Treeview(frame, columns=list(range(len(columns))), show='headings',
                        height=height, selectmode='browse')
    for idx, (name, width) in enumerate(columns):
        view.heading(idx, text=name, anchor='w')
        view.column(idx, width=round(width * parent.winfo_fpixels('1i')/96), minwidth=45, anchor='w')
    scroll = ttk.Scrollbar(frame, orient='vertical', command=view.yview)
    view.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    view.pack(fill='both', expand=True)
    view.tag_configure('review', foreground=GOLD)
    return view


def date(utc):
    return datetime.fromtimestamp(utc).strftime('%d.%m  %H:%M:%S')


def decimal(value):
    return f'{value:,.2f}'.replace(',', ' ').replace('.', ',')


def details(data, rows, logs):
    lines = [f"{date(data['utc'])}    /    {data['seconds']:.1f} с    /    IPv4",
             f"Пакеты  {data['packets']}    ·    сохранено измерений  {data['samples']}"
             f"    ·    пропущено из-за лимита потоков  {data['untracked']}"
             f"    ·    фрагменты и ошибки  {data['invalid']}",
             f"Пропуски Packet Monitor  {data['missed']}    ·    крупные или объединённые сегменты  {data['offloaded']}",
             f"Сегменты без длины IP  {data['unknown_length']}    ·    оценено по TCP  {data['estimated']}",
             'Полнота захвата Windows неизвестна. Каждый узел оценивается отдельно.',
             'Метка отражает сходство с образцами и не предсказывает решение оператора.']
    if logs:
        events, ids = diagnostics.match(logs, data)
        lines.extend(['', f'Журналы    /    событий за интервал  {len(events)}'
                          f'    ·    общих сеансов Betty и шлюза  {len(ids)}'])
        for ts, component, sid, name, build, stats, _ in events[:100]:
            lines.append(f"{date(ts)}   {component}   {name}   {build}   "
                         f"{'● ' if sid in ids else ''}{sid[:8]}   {stats}")
        if len(events) > 100:
            lines.append('Показаны первые 100 событий.')
    for idx, result in rows:
        lines.extend(['', f"Узел {idx:03}   /   {explain(result['verdict'])}   /   {explain(result['reason'])}"])
        for evidence in result['evidence']:
            lines.append(f"    {explain(evidence['rule'])}    ·    потоки {evidence['flows']}")
        for flow in result.get('decisions', []):
            d = flow.get('behavior', {}).get('distances')
            hint = f"    расстояние до веба {d['web']:.3f}, до туннеля {d['tunnel']:.3f}" if d else ''
            signals = ', '.join(flow['udp_handshakes']['signals'])
            lines.append(f"    #{flow['flow_id']}   {flow['transport'].upper()}    "
                         f"{flow['packets']} пак.    {explain(flow['verdict'])}    "
                         f"{explain(flow['reason'])} {signals}{hint}")
    return '\n'.join(lines)


class Graph(tk.Canvas):
    def __init__(self, parent):
        self.scale_factor = parent.winfo_fpixels('1i') / 96
        super().__init__(parent, bg=PANEL, highlightthickness=0, height=int(150*self.scale_factor))
        self.samples = []
        self.bind('<Configure>', lambda _: self.draw())

    def draw(self):
        self.delete('all')
        width, bottom = self.winfo_width() - 15*self.scale_factor, self.winfo_height() - 25*self.scale_factor
        if width < 100:
            return
        high = max((max(v) for v in self.samples), default=0) * 8e-6
        high = max(1, round(high * 1.16, 1))
        left = 64*self.scale_factor
        for n in range(5):
            y = bottom - (bottom - 14) * n / 4
            self.create_line(left, y, width, y, fill='#29374b', dash=(3, 5))
            self.create_text(left - 9, y, text=f'{high*n/4:.2f}', font=(FONT, 9), fill=MUTED, anchor='e')
        for n in (0, 15, 30, 45, 60):
            self.create_text(left + (width-left)*n/60, bottom + 12*self.scale_factor,
                             text=str(n-60)+' с' if n < 60 else '0', font=(FONT, 9), fill=MUTED)
        for side, color in [(1, MINT), (0, BLUE)]:
            points = []
            for n, pair in enumerate(self.samples):
                x = width - (len(self.samples) - 1 - n) * (width - left) / 60
                y = bottom - (bottom - 14) * pair[side] * 8e-6 / high
                points.extend([x, y])
            if len(points) > 2:
                self.create_line(*points, fill=color, width=2, joinstyle='round')
            if points:
                self.create_oval(x-3, y-3, x+3, y+3, fill=color, outline='')
        if not self.samples:
            self.create_text((width+left)/2, bottom/2, text='График появится после начала наблюдения',
                             font=(FONT, 11), fill=MUTED)


class App:
    def __init__(self, root, database):
        self.root, self.store = root, History(database)
        root.title('Observer   /   Rogue')
        icon = Path(__file__).with_name('Observer.ico')
        if icon.is_file():
            root.iconbitmap(str(icon))
        root.configure(bg=BG)
        scale = max(1, root.winfo_fpixels('1i') / 96)
        width = min(int(1160*scale), root.winfo_screenwidth()-36)
        height = min(int(840*scale), root.winfo_screenheight()-90)
        root.geometry(f'{width}x{height}')
        root.minsize(min(width, int(1010*scale)), min(height, int(710*scale)))
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.events = queue.Queue(maxsize=12)
        self.stop = threading.Event()
        self.thread = None
        self.closing = False
        self.logs = []
        self.data = None
        self.previous = []
        self.tabs, self.pages = [], []
        self.setup_styles()
        bar = tk.Frame(root, bg=BG)
        bar.pack(fill='x', padx=26, pady=(17, 15))
        logo = tk.Canvas(bar, width=37, height=36, bg=BG, highlightthickness=0)
        logo.pack(side='left')
        logo.create_oval(2, 2, 34, 34, outline=MINT, width=2)
        logo.create_oval(10, 10, 26, 26, outline=BLUE, width=2)
        logo.create_oval(15, 15, 21, 21, fill=MINT, outline='')
        text(bar, 'Observer', 17, bold=True).pack(side='left', padx=(7, 32))
        for i, caption in enumerate(['Наблюдение', 'История', 'Сравнение']):
            tab = button(bar, caption, lambda n=i: self.show(n))
            tab.pack(side='left', padx=2)
            self.tabs.append(tab)
            self.pages.append(tk.Frame(root, bg=BG))
        self.state = text(bar, '●   Остановлено', 10, MUTED, True)
        self.state.pack(side='right')
        footer = tk.Frame(root, bg=BG)
        footer.pack(side='bottom', fill='x', padx=26, pady=10)
        self.info = text(footer, 'Только это устройство   /   Без записи содержимого, адресов и портов', 9, MUTED)
        self.info.pack(side='left')
        self.log_button = button(footer, 'Открыть журналы', self.read_logs)
        self.log_button.pack(side='right')
        self.reset_logs = button(footer, 'Забыть', self.forget_logs)
        self.live_page()
        self.history_pages()
        self.show(0)
        self.refresh()
        self.root.after(150, self.poll)

    def setup_styles(self):
        style = ttk.Style(self.root)
        style.theme_use('clam')
        style.configure('Treeview', background=PANEL, foreground=INK, fieldbackground=PANEL,
                        borderwidth=0, rowheight=int(self.root.winfo_fpixels('1i') / 3), font=(FONT, 10))
        style.map('Treeview', background=[('selected', '#284565')], foreground=[('selected', INK)])
        style.configure('Treeview.Heading', background=SOFT, foreground=MUTED, relief='flat',
                        padding=7, font=(FONT, 9, 'bold'))
        style.map('Treeview.Heading', background=[('active', SOFT)])
        style.configure('TCombobox', arrowcolor=MINT, foreground=INK, fieldbackground=SOFT,
                        background=SOFT, borderwidth=0, padding=6)
        style.map('TCombobox', fieldbackground=[('readonly', SOFT)], foreground=[('readonly', INK)],
                  selectbackground=[('readonly', SOFT)], selectforeground=[('readonly', INK)])
        style.configure('Vertical.TScrollbar', troughcolor=PANEL, background=SOFT, arrowcolor=MUTED,
                        borderwidth=0, width=12)

    def show(self, selected):
        self.active = selected
        for i, page in enumerate(self.pages):
            page.pack_forget()
            self.tabs[i].configure(fg=MINT if selected == i else MUTED, bg=PANEL if selected == i else BG)
        self.pages[selected].pack(fill='both', expand=True, padx=26)
        if selected:
            self.reload()

    def live_page(self):
        page = self.pages[0]
        top = tk.Frame(page, bg=PANEL, padx=15, pady=12)
        top.pack(fill='x')
        for i, name in enumerate(('Сетевой адаптер', 'Удалённый IPv4  ·  необязательно', 'Метка версии или контроля')):
            text(top, name, 9, MUTED).grid(row=0, column=i, sticky='w', padx=4, pady=(0, 5))
        top.columnconfigure(0, weight=1)
        self.device = ttk.Combobox(top, state='readonly', font=(FONT, 10), width=26)
        self.device.grid(row=1, column=0, sticky='ew', padx=4)
        self.peer, self.label = [tk.Entry(top, font=(FONT, 10), fg=INK, bg=SOFT,
                                  insertbackground=MINT, relief='flat', width=w) for w in (26, 23)]
        for col, field in enumerate([self.peer, self.label], 1):
            field.grid(row=1, column=col, ipady=7, padx=4, sticky='ew')
        self.update_devices = button(top, 'Обновить', self.refresh)
        self.update_devices.grid(row=1, column=3, padx=4)
        self.toggle = button(top, 'Начать', self.toggle_capture, MINT, BG, width=12)
        self.toggle.grid(row=1, column=4, padx=(6, 0))
        self.keep = tk.BooleanVar(value=True)
        self.save = tk.Checkbutton(top, text='Сохранять историю до 30 дней', font=(FONT, 9),
                                   bg=PANEL, activebackground=PANEL, fg=MUTED, activeforeground=INK,
                                   selectcolor=SOFT, variable=self.keep, cursor='hand2')
        self.save.grid(row=2, column=0, sticky='w', pady=(5, 0))
        text(top, 'Выберите Wi-Fi или Ethernet. Для захвата нужны права администратора.',
             9, MUTED).grid(row=2, column=1, columnspan=4, sticky='w', pady=(5, 0))
        cards = tk.Frame(page, bg=BG)
        cards.pack(fill='x', pady=12)
        self.metrics = []
        for i, (name, color) in enumerate([('↓  Приём, Мбит/с', MINT), ('↑  Отдача, Мбит/с', BLUE),
                                         ('Потоки', INK), ('TCP RTT, мс', INK), ('TCP RST', INK)]):
            cards.columnconfigure(i, weight=1, uniform='metric')
            box = tk.Frame(cards, bg=PANEL, padx=15, pady=8)
            box.grid(row=0, column=i, sticky='ew', padx=(0 if i == 0 else 6, 0 if i == 4 else 6))
            text(box, name, 10, MUTED).pack(fill='x')
            self.metrics.append(text(box, '—', 18, color, True))
            self.metrics[-1].pack(fill='x')
        chart = tk.Frame(page, bg=PANEL, padx=12, pady=8)
        chart.pack(fill='x')
        text(chart, 'Трафик за 60 секунд', 11, bold=True).pack(anchor='w')
        self.graph = Graph(chart)
        if self.root.winfo_screenheight() / self.root.winfo_fpixels('1i') < 9:
            self.graph.configure(height=int(self.root.winfo_fpixels('1i')))
        self.graph.pack(fill='x')
        head = tk.Frame(page, bg=BG)
        head.pack(fill='x', pady=(13, 8))
        self.heading = text(head, 'Оценка узлов', 12, bold=True)
        self.heading.pack(side='left')
        self.more = button(head, 'Разбор интервала', lambda: self.inspect(self.data), state='disabled')
        self.more.pack(side='right')
        self.nodes = table(page, [('Узел', 72), ('Потоки', 75), ('Сходство с туннелем', 167),
                                  ('Оценка', 215), ('Основание', 406)], 4)
        self.nodes.bind('<Double-1>', lambda _: self.inspect(self.data))
        text(page, 'Метки предварительные. Счётчики относятся к текущей минуте. Пропуски видны в разборе интервала.',
             9, MUTED).pack(anchor='w', pady=(6, 0))

    def history_pages(self):
        self.days = tk.StringVar(value='7 дней')
        for index in (1, 2):
            page = self.pages[index]
            bar = tk.Frame(page, bg=BG)
            bar.pack(fill='x', pady=(5, 15))
            period = ttk.Combobox(bar, state='readonly', textvariable=self.days,
                                  values=['1 день', '7 дней', '30 дней'], width=12, font=(FONT, 10))
            period.pack(side='left', padx=(0, 14))
            period.bind('<<ComboboxSelected>>', lambda _: self.reload())
            if index == 1:
                self.count = text(bar, '', 10, MUTED)
                self.count.pack(side='left')
                button(bar, 'Очистить', self.clear, SOFT, RED).pack(side='right')
                button(bar, 'Пересчитать', self.replay, MINT, BG).pack(side='right', padx=10)
                self.history = table(page, [('Начало', 136), ('Метка', 158), ('Секунды', 80),
                    ('Приём, МиБ', 111), ('Отдача, МиБ', 111), ('Потоки', 78), ('RTT, мс', 85),
                    ('RST', 55), ('Проверить / узлы', 144)])
                self.history.bind('<Double-1>', lambda _: self.replay())
                note = 'Выберите запись для пересчёта и сверки с журналами. Исходная оценка сохранится.'
            else:
                text(bar, 'Сводка по версиям и режимам', 13, bold=True).pack(side='left')
                self.comparison = table(page, [('Метка', 162), ('Выборка', 90), ('Эталон', 96), ('Записей', 80),
                    ('Минуты', 82), ('↓ Мбит/с', 96), ('↑ Мбит/с', 96), ('RST', 54), ('Проверить / узлы', 148)])
                note = 'Средняя нагрузка за время наблюдения. Один узел в разные минуты учитывается повторно.'
            text(page, note, 10, MUTED).pack(anchor='w', pady=10)

    def refresh(self):
        self.addresses = sensor.adapters()
        self.device.configure(values=[f'{name}   ·   {ip}' for name, ip in self.addresses])
        if self.addresses:
            preferred = next((i for i, (name, _) in enumerate(self.addresses)
                              if name.lower().startswith(('wi-fi', 'ethernet', 'беспровод'))), 0)
            self.device.current(preferred)
        else:
            self.device.set('Нет активных адаптеров')

    def reload(self):
        days = int(self.days.get().split()[0])
        if self.active == 1:
            self.history.delete(*self.history.get_children())
            results = self.store.list(days)
            self.count.configure(text=f'Записей за период    {len(results)}')
            for r in results:
                self.history.insert('', 'end', iid=str(r['id']),
                    values=(date(r['utc']), r['label'], round(r['seconds'], 1), decimal(r['received']/2**20),
                            decimal(r['sent']/2**20), r['flows'], r['rtt'] if r['rtt'] is not None else '—',
                            r['resets'], f"{r['reviews']} / {r['peers']}"),
                    tags=('review',) if r['reviews'] else ())
        if self.active == 2:
            self.comparison.delete(*self.comparison.get_children())
            for r in self.store.compare(days):
                self.comparison.insert('', 'end', values=(r['label'], 'Один IP' if r['filtered'] else 'Все',
                    r['model'][:8], r['records'], decimal(r['duration']/60), decimal(r['down']),
                    decimal(r['up']), r['resets'], f"{r['reviews']} / {r['peers']}"))

    def replay(self):
        keys = self.history.selection()
        if not keys:
            messagebox.showinfo('История', 'Выберите запись для пересчёта.')
            return
        self.inspect(self.store.replay(int(keys[0])))

    def inspect(self, data):
        if not data:
            return
        win = tk.Toplevel(self.root, bg=BG)
        win.title('Observer   /   Разбор интервала')
        scale = self.root.winfo_fpixels('1i') / 96
        win.geometry(f'{min(self.root.winfo_screenwidth()-60, int(1040*scale))}x{int(660*scale)}')
        header = tk.Frame(win, bg=BG)
        header.pack(fill='x', padx=18, pady=14)
        text(header, 'Повторный анализ', 14, bold=True).pack(side='left')
        chart = Graph(win)
        chart.samples = data['series']
        chart.configure(height=int(122*scale))
        chart.pack(fill='x', padx=18, pady=(0, 9))
        text(header, '↓  Приём', 10, MINT).pack(side='left', padx=(22, 8))
        text(header, '↑  Отдача, Мбит/с', 10, BLUE).pack(side='left')
        area = tk.Text(win, bg=PANEL, fg=INK, font=(FONT, 11), relief='flat', wrap='word',
                       selectbackground=SOFT, padx=12, pady=12, spacing1=4)
        scroll = ttk.Scrollbar(win, command=area.yview)
        scroll.pack(side='right', fill='y')
        area.configure(yscrollcommand=scroll.set)
        area.pack(fill='both', expand=True, padx=(18, 0), pady=(0, 18))
        def render(rule):
            area.configure(state='normal')
            area.delete('1.0', 'end')
            area.insert('end', 'Правила ' + rule + '     /     ' + details(data, analyze(data, rule), self.logs))
            area.configure(state='disabled')
        for rule in ('v2', 'v1'):
            button(header, 'Правила ' + rule, lambda r=rule: render(r)).pack(side='right', padx=4)
        render('v2')

    def read_logs(self):
        paths = filedialog.askopenfilenames(title='Выберите журналы Betty и/или шлюза',
                    filetypes=[('Журналы', '*.jsonl *.zip *.tar.gz *.tgz'), ('Все файлы', '*')])
        if paths:
            try:
                self.logs = diagnostics.load(paths)
                self.info.configure(text=f'Загружено событий в память   {len(self.logs)}   /   Откройте разбор интервала')
                self.reset_logs.pack(side='right', padx=7)
            except Exception as exc:
                messagebox.showerror('Не удалось прочитать журналы', str(exc)[:180])

    def forget_logs(self):
        self.logs.clear()
        self.reset_logs.pack_forget()
        self.info.configure(text='Журналы удалены из памяти')

    def clear(self):
        if messagebox.askyesno('Очистить историю', 'Удалить все сохранённые интервалы Observer на этом компьютере?'):
            self.store.clear()
            self.reload()

    def toggle_capture(self):
        if self.thread:
            self.toggle.configure(state='disabled', text='Остановка…')
            self.stop.set()
            return
        if self.device.current() < 0:
            messagebox.showerror('Сеть', 'Выберите активный адаптер.')
            return
        local = self.addresses[self.device.current()][1]
        peer = self.peer.get().strip()
        label = self.label.get().strip() or 'Без метки'
        if not LABEL.fullmatch(label):
            messagebox.showerror('Метка', 'Допустимы буквы, цифры, пробел и знаки + . ( ) - до 32 символов.')
            return
        if peer:
            try:
                address = ipaddress.IPv4Address(peer)
                if peer == local or address.is_loopback or address.is_multicast or address.is_unspecified:
                    raise ValueError
            except ValueError:
                messagebox.showerror('Фильтр', 'Укажите один удалённый IPv4 или оставьте поле пустым.')
                return
        if not ctypes.windll.shell32.IsUserAnAdmin():
            if messagebox.askyesno('Права администратора', 'Для захвата нужны права администратора. '
                    'Открыть Observer с повышенными правами? Выберите адаптер и нажмите «Начать» в новом окне.'):
                args = '' if getattr(sys, 'frozen', False) else subprocess.list2cmdline([str(Path(sys.argv[0]).resolve())])
                launch = ctypes.windll.shell32.ShellExecuteW
                launch.restype = ctypes.c_void_p
                if (launch(None, 'runas', sys.executable, args, None, 1) or 0) > 32:
                    self.close()
            return
        self.label_value = label
        self.data, self.previous = None, []
        self.nodes.delete(*self.nodes.get_children())
        self.more.configure(state='disabled')
        self.heading.configure(text='Ожидание трафика')
        self.graph.samples = []
        self.graph.draw()
        for item in self.metrics:
            item.configure(text='—')
        self.stop.clear()
        for item in (self.device, self.update_devices, self.peer, self.label, self.save):
            item.configure(state='disabled')
        self.state.configure(text='●   Подключение', fg=GOLD)
        self.toggle.configure(text='Остановить', bg=RED)
        self.thread = threading.Thread(target=self.worker, args=(local, peer), daemon=True)
        self.thread.start()

    def worker(self, local, peer):
        try:
            sensor.collect(local, peer, self.stop, lambda kind, data: self.events.put((kind, data)))
        except Exception as exc:
            self.events.put(('error', str(exc)[:240]))
        finally:
            self.events.put(('done', None))

    def display(self, data, final):
        series = data['series']
        complete = series[:int(data['seconds'])]
        self.graph.samples = (self.previous + complete)[-60:]
        self.graph.draw()
        recent = complete[-1] if complete else [v / max(.001, data['seconds']) for v in series[0]]
        values = (decimal(recent[1]*8e-6), decimal(recent[0]*8e-6), data['flows'],
                  data['rtt_ms'] if data['rtt_ms'] is not None else '—', data['resets'])
        for item, value in zip(self.metrics, values):
            item.configure(text=value)
        if final:
            self.previous = self.graph.samples
        if not data['peers'] and not final:
            return
        self.data = data
        rows = analyze(data)
        self.more.configure(state='normal')
        self.nodes.delete(*self.nodes.get_children())
        for idx, r in rows:
            counts = r.get('flow_verdicts', {})
            self.nodes.insert('', 'end', values=(f'№ {idx:03}', r.get('flows', '—'),
               counts.get('possible_tunnel', 0) + counts.get('protocol_match', 0),
               explain(r['verdict']), explain(r['reason'])), tags=(r['verdict'],))
        status = f"Узлы   {len(rows)}     /     На проверку   {reviews(rows)}     /     {data['seconds']:.0f} с"
        if data['missed'] or data['untracked'] or data['invalid']:
            status += '     /     Неполная запись'
        elif data['unknown_length']:
            status += '     /     Объём приблизительный'
        self.heading.configure(text=status)
        if final and self.keep.get() and (data['packets'] or data['invalid']):
            self.store.add(data, self.label_value, rows)
            if self.active:
                self.reload()

    def poll(self):
        try:
            while not self.events.empty():
                kind, data = self.events.get_nowait()
                if kind == 'ready':
                    self.state.configure(text='●   Идёт наблюдение', fg=MINT)
                elif kind == 'error':
                    messagebox.showerror('Захват прерван', data)
                elif kind == 'done':
                    self.thread = None
                    self.state.configure(text='●   Остановлено', fg=MUTED)
                    self.toggle.configure(state='normal', text='Начать', bg=MINT)
                    self.device.configure(state='readonly')
                    for item in (self.update_devices, self.peer, self.label, self.save):
                        item.configure(state='normal')
                    if self.closing:
                        self.close()
                        return
                else:
                    self.display(data, kind == 'final')
        except Exception as exc:
            self.stop.set()
            messagebox.showerror('Ошибка обработки', str(exc)[:240])
        if self.root.winfo_exists():
            self.root.after(150, self.poll)

    def close(self):
        if self.thread:
            self.closing = True
            self.stop.set()
        else:
            self.store.close()
            self.root.destroy()


def run():
    ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk()
    try:
        App(root, Path(os.environ['LOCALAPPDATA']) / 'RogueObserver' / 'history.sqlite3')
    except Exception as exc:
        root.withdraw()
        messagebox.showerror('Observer', str(exc)[:240])
        root.destroy()
        return
    root.mainloop()
