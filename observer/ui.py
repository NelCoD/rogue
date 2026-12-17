"""Windows desktop UI. No automatic capture or journal access."""
from datetime import datetime
from collections import defaultdict
import ctypes
import ipaddress
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import diagnostics
import analysis_text
import correlation
import exports
import measurements
from history import History, analyze, eligible, explain, reviews, LABEL
import pktmon
import report
from repetitions import for_window
import sensor
from tcp_progress import summarize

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


def table(parent, columns, height=8, *, horizontal=False):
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
    if horizontal:
        across = ttk.Scrollbar(frame, orient='horizontal', command=view.xview)
        across.pack(side='bottom', fill='x')
        view.configure(xscrollcommand=across.set)
    view.pack(fill='both', expand=True)
    view.tag_configure('review', foreground=GOLD)
    view.tag_configure('series', foreground=BLUE)
    return view


def date(utc):
    return datetime.fromtimestamp(utc).strftime('%d.%m  %H:%M:%S')


def decimal(value):
    return f'{value:,.2f}'.replace(',', ' ').replace('.', ',')


def details(data, rows, logs, *, selected=None, tcp_only=False, repeats_only=False, options=None):
    nodes = summarize(data)
    patterns = for_window(data, nodes)
    by_node = defaultdict(list)
    for p in patterns:
        by_node[p['node']].append(p)
    lines = [f"{date(data['utc'])}    /    {data['seconds']:.1f} с    /    IPv4",
             f"Пакеты  {data['packets']}    ·    сохранено измерений  {data['samples']}"
             f"    ·    за лимитом  {data['untracked']}"
             f"    ·    фрагменты и ошибки  {data['invalid']}",
             f"Пропуски Packet Monitor  {data['missed']}    ·    крупные или объединённые сегменты  {data['offloaded']}",
             f"Сегменты без длины IP  {data['unknown_length']}    ·    оценено по TCP  {data['estimated']}",
             'Полнота захвата Windows неизвестна. Каждый узел оценивается отдельно.',
             'Метка отражает сходство с образцами и не предсказывает решение оператора.']
    lines.extend(report.window_summary(data, rows, nodes, patterns))
    if data.get('adapter') == 'physical' and data.get('purpose') == 'gateway' and data.get('filtered'):
        from traffic_detection.tspu import inspect
        model = inspect([data])
        c = model['counts']
        if model['quality'] == 'local' and c.get('connections'):
            lines.extend(['', 'Внешний канал   /   условная модель ТСПУ по видимым соединениям',
                          'Состояние накопительное с начала наблюдения потока. Метки v1/v2 в модель не входят.',
                          f"Без исходного SYN  {c.get('midstream', 0)} из {c['connections']}   ·   "
                          f"полных ClientHello  {c.get('parsed', 0)}   ·   "
                          f"видимых расширений SNI  {c.get('sni', 0)}",
                          f"Свыше 16 КиБ уникальных данных ↓  {c.get('past_16k', 0)} из "
                          f"{c.get('down_measured', 0)} доступных. Это проверка гипотезы о пределе на соединение."])
    lines.extend(analysis_text.mark_line(m) for m in data.get('marks', []))
    if logs:
        joint = correlation.join([data], logs, **(options or {}))
        lines.extend(['', 'Журналы   /   привязка в пределах окна', *analysis_text.overview(joint)])
        for i, event in enumerate(joint['events'][:100], 1):
            lines.extend(analysis_text.event_lines(event, i))
        if len(joint['events']) > 100:
            lines.append('Показаны первые 100 событий.')
    lines.extend(['', 'Время в потоке отсчитывается от первого наблюдаемого пакета. ↑ исходящие, ↓ входящие.'])
    if repeats_only and not patterns:
        lines.append('Повторяющихся событий в доступных данных не найдено.')
    for idx, result in sorted(rows, key=lambda x: (x[0] != selected, x[0] not in by_node,
                                                    -report.priority(nodes[x[0]]))):
        incomplete = data['peers'][idx-1]['quality'] == 'incomplete'
        if (tcp_only and not nodes[idx]) or (repeats_only and idx not in by_node):
            continue
        verdict = 'Вне оценки' if incomplete else explain(result['verdict'])
        lines.extend(['', f"Узел {idx:03}   /   {verdict}   /   {explain(result['reason'])}"])
        if incomplete:
            issues = data['peers'][idx-1].get('issues')
            lines.append('    Неполные данные. Часть наблюдений могла быть пропущена.'
                         + (f' Пропусков у узла  {issues}' if issues else ''))
        matching = set()
        for p in by_node.get(idx, ()):
            matching.update(p['flows'])
            ids = ', '.join(str(fid) for fid in p['flows'])
            lines.append(f"    Серия   ·   {report.EVENTS[p['event']][1]}   ·   {p['count']} из {p['attempts']}"
                         f"   ·   интервалов {p['windows']}   ·   потоки здесь  {ids}")
        for fid, tcp in nodes[idx].items():
            if repeats_only and fid not in matching:
                continue
            lines.extend(report.flow_lines(fid, tcp))
        if tcp_only or repeats_only:
            continue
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
        self.markers = []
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
        for age in self.markers:
            if 0 <= age <= 60:
                x = width-(width-left)*age/60
                self.create_line(x, 12, x, bottom, fill=GOLD, dash=(3,3))
                self.create_polygon(x-5, 6, x+5, 6, x, 13, fill=GOLD)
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
        self.options = {}
        self.pending_marks = []
        self.recent_marks = []
        self.volatile = []
        self.legacy_csv = {}
        self.reports = []
        self.betty_preset = None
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
        for i, caption in enumerate(['Наблюдение', 'История', 'Сравнение', 'Анализ']):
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
        self.analysis_page()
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
        style.configure('TNotebook', background=BG, borderwidth=0)
        style.configure('TNotebook.Tab', background=SOFT, foreground=MUTED, padding=(12, 6), font=(FONT,10,'bold'))
        style.map('TNotebook.Tab', foreground=[('selected',MINT)], background=[('selected',PANEL)])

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
        self.device.bind('<<ComboboxSelected>>', self.adapter_hint)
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
        self.purpose = ttk.Combobox(top, state='readonly', font=(FONT, 10), width=17,
                                   values=['Цель  ·  ' + report.PURPOSE[k] for k in sensor.PURPOSES])
        self.purpose.current(0)
        self.purpose.grid(row=2, column=1, sticky='ew', padx=4, pady=(6, 0))
        self.purpose.bind('<<ComboboxSelected>>', self.adapter_hint)
        self.hint = text(top, '', 9, MUTED)
        self.hint.grid(row=2, column=2, columnspan=3, sticky='w', padx=4, pady=(6, 0))
        marks = tk.Frame(page, bg=BG)
        marks.pack(fill='x', pady=(8,0))
        self.mark_kind = ttk.Combobox(marks, state='readonly', values=list(measurements.MARKS.values()),
                                      width=24, font=(FONT,10))
        self.mark_kind.current(0)
        self.mark_kind.pack(side='left')
        self.comment = tk.Entry(marks, font=(FONT,10), width=20, fg=INK, bg=SOFT, insertbackground=MINT, bd=0)
        self.comment.pack(side='left', fill='x', expand=True, ipady=7, padx=7)
        self.comment.bind('<Return>', lambda _: self.mark_button.invoke())
        self.mark_button = button(marks, '+ Метка', self.mark, state='disabled')
        self.mark_button.pack(side='left')
        self.last_mark = text(marks, 'Комментарий до 240 знаков', 9, MUTED, width=33)
        self.last_mark.pack(side='left', padx=(9,0))
        cards = tk.Frame(page, bg=BG)
        cards.pack(fill='x', pady=8)
        self.metrics = []
        for i, (name, color) in enumerate([('↓  Приём, Мбит/с', MINT), ('↑  Отдача, Мбит/с', BLUE),
                                         ('Потоки', INK), ('SYN RTT, мс', INK), ('TCP RST', INK)]):
            cards.columnconfigure(i, weight=1, uniform='metric')
            box = tk.Frame(cards, bg=PANEL, padx=15, pady=8)
            box.grid(row=0, column=i, sticky='ew', padx=(0 if i == 0 else 6, 0 if i == 4 else 6))
            text(box, name, 10, MUTED).pack(fill='x')
            self.metrics.append(text(box, '—', 18, color, True))
            self.metrics[-1].pack(fill='x')
        chart = tk.Frame(page, bg=PANEL, padx=12, pady=8)
        chart.pack(fill='x')
        self.chart_label = text(chart, 'Трафик за 60 секунд', 10, bold=True)
        self.chart_label.pack(anchor='w')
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
        self.nodes = table(page, [('Узел', 70), ('Потоки', 74), ('Ход TCP и TLS', 245),
                                  ('Сходство с VPN', 175), ('Основание', 354)], 4)
        self.nodes.bind('<Double-1>', self.inspect_node)
        text(page, '× показывает число попыток с одним событием. Двойной щелчок открывает узел первым в разборе.',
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
                self.history = table(page, [('Начало', 123), ('Метка', 94), ('Сенсор · адаптер · цель', 180),
                    ('Сек.', 44), ('↓ МиБ', 60), ('↑ МиБ', 60), ('Потоки', 59), ('RTT, мс', 60),
                    ('RST', 42), ('Серии', 60), ('Проверка', 80), ('Пропуск', 69)])
                self.history.bind('<Double-1>', lambda _: self.replay())
                note = 'Серии — повторы TCP и TLS в v3. Проверка — узлы с меткой из допущенных. Пропуск — узлы вне оценки.'
            else:
                text(bar, 'Сводка по версиям и режимам', 13, bold=True).pack(side='left')
                self.comparison = table(page, [('Метка', 94), ('Сенсор · адаптер · цель', 180), ('Фильтр', 64),
                    ('Эталон', 77), ('Окна', 47), ('Мин.', 52), ('↓ Мбит/с', 74), ('↑ Мбит/с', 74),
                    ('RST', 42), ('Серии', 72), ('Проверка', 80), ('Пропуск', 69)])
                note = 'Серии — интервалы с повторами из пригодных в v3. Узлы в разные минуты учитываются отдельно.'
            text(page, note, 10, MUTED).pack(anchor='w', pady=10)

    def mark(self):
        try:
            kind = list(measurements.MARKS)[self.mark_kind.current()]
            m = measurements.marker(kind, self.comment.get(), self.time_base+time.monotonic())
        except ValueError as exc:
            messagebox.showinfo('Метка', str(exc))
            return
        self.pending_marks.append(m)
        self.comment.delete(0, 'end')
        self.last_mark.configure(text=analysis_text.clock(m['utc'])[6:]+'  '+measurements.MARKS[kind], fg=MINT)

    def analysis_page(self):
        page = self.pages[3]
        bar = tk.Frame(page, bg=BG)
        bar.pack(fill='x', pady=(0,7))
        period = ttk.Combobox(bar, state='readonly', textvariable=self.days,
                              values=['1 день','7 дней','30 дней'], width=9, font=(FONT,10))
        period.pack(side='left')
        period.bind('<<ComboboxSelected>>', lambda _: self.reload())
        button(bar, 'Обновить', self.reload).pack(side='left', padx=6)
        button(bar, 'Старый CSV', self.open_csv).pack(side='left')
        text(bar, 'Выберите замеры с Ctrl или Shift', 10, MUTED).pack(side='left', padx=12)
        self.export_buttons = []
        for label, detail in [('Детали JSON', True), ('Итоги CSV', False)]:
            control = button(bar, label, lambda d=detail: self.export(d), state='disabled')
            control.pack(side='right', padx=3)
            self.export_buttons.append(control)
        holder = tk.Frame(page, bg=PANEL)
        holder.pack(fill='x')
        self.runs = table(holder, [('Начало',129), ('Метка',153), ('Сенсор · адаптер · цель',205),
                                   ('Окна',64), ('Мин.',67), ('↓ Мбит/с',94), ('↑ Мбит/с',94), ('Метки',66)], 4)
        self.runs.configure(selectmode='extended')
        self.runs.bind('<Double-1>', lambda _: self.calculate())
        bar = tk.Frame(page, bg=BG)
        bar.pack(fill='x', pady=8)
        text(bar, 'Поправка, с   Betty', 10, MUTED).pack(side='left')
        self.offsets = []
        for label, initial in [('Шлюз','0'), ('Серия','авто')]:
            field = tk.Entry(bar, bg=SOFT, fg=INK, insertbackground=MINT, bd=0, font=(FONT,10), width=8)
            field.insert(0, initial)
            field.pack(side='left', ipady=7, padx=7)
            self.offsets.append(field)
            text(bar, label, 10, MUTED).pack(side='left')
        self.cadence = ttk.Combobox(bar, values=['Авто','Минутная','Штатная'], state='readonly', width=11, font=(FONT,10))
        self.cadence.current(0)
        self.cadence.pack(side='left', padx=7)
        button(bar, 'Рассчитать', self.calculate, MINT, BG).pack(side='left')
        self.focus_run = ttk.Combobox(bar, width=26, state='readonly', font=(FONT,10))
        self.focus_run.pack(side='right')
        self.focus_run.bind('<<ComboboxSelected>>', lambda _: self.render_tab())
        button(bar, 'К метке →', self.next_mark).pack(side='left', padx=6)
        self.help = text(page, '', 9, MUTED)
        self.help.pack(side='bottom', anchor='w', pady=5)
        self.book = ttk.Notebook(page)
        self.book.pack(fill='both', expand=True)
        self.panels = []
        for name in ['Показатели', 'Хронология и каналы', 'Сессии и TCP']:
            panel = tk.Frame(self.book, bg=PANEL)
            self.book.add(panel, text=name)
            self.panels.append(panel)
        self.book.bind('<<NotebookTabChanged>>', lambda _: self.render_tab())
        self.clear_reports()

    def reload_runs(self, days):
        selected = {self.run_map[k]['run'] for k in self.runs.selection()} if hasattr(self, 'run_map') else set()
        self.runs.delete(*self.runs.get_children())
        self.run_map = {}
        runs = list(self.store.runs(days)) + [r for r, _ in self.legacy_csv.values()]
        if self.volatile:
            data = self.data
            entry = dict(label=self.label_value+' · RAM', adapter=data['adapter'], purpose=data['purpose'],
                         sensor=data['sensor_version'], model='', rules=data['rules'], run=data['run'],
                         filtered=data['filtered'], utc=self.volatile[0]['utc'], windows=len(self.volatile),
                         marks=sum(len(w['marks']) for w in self.volatile), volatile=True,
                         **{k:sum(w[k] for w in self.volatile) for k in ('seconds','received','sent')})
            entry.update(measurements.rates(entry))
            runs.append(entry)
        for i, row in enumerate(sorted(runs, key=lambda r:r['utc'], reverse=True)):
            self.run_map[str(i)] = dict(row)
            self.runs.insert('', 'end', iid=str(i), values=(date(row['utc']), row['label'],
                report.context(row) if row['sensor'] else 'CSV · МСК', row['windows'], decimal(row['seconds']/60),
                decimal(row['down']), decimal(row['up']), row['marks'] if row['sensor'] else '—'))
            if row['run'] in selected:
                self.runs.selection_add(str(i))
        if runs and not self.runs.selection():
            self.runs.selection_set('0')

    def clear_reports(self):
        self.reports = []
        self.timeline_view = None
        for panel in self.panels:
            for child in panel.winfo_children():
                child.destroy()
        for control in self.export_buttons:
            control.configure(state='disabled')
        self.focus_run.set('')
        self.focus_run.configure(values=[])
        self.help.configure(text='Поправка прибавляется ко времени журнала. Авто использует пары допуска и готовности.')
        text(self.panels[0], 'Выберите один или несколько замеров и нажмите «Рассчитать».', 11, MUTED).pack(pady=25)

    def open_csv(self):
        paths = filedialog.askopenfilenames(title='Минутные отчёты Observer', filetypes=[('CSV', '*.csv')])
        if not paths:
            return
        try:
            pairs = [exports.legacy_csv(p) for p in paths]
            self.legacy_csv.update({r['run']:(r,w) for r,w in pairs})
            self.reload()
            self.runs.selection_set(*[k for k,r in self.run_map.items() if r['run'] in self.legacy_csv])
        except (OSError, ValueError, KeyError, TypeError, exports.csv.Error):
            messagebox.showerror('Импорт CSV', 'Нужен минутный отчёт observer-ГГГГММДД-ЧЧММСС.csv с временем МСК.')

    def calculate(self):
        keys = self.runs.selection()
        if not keys:
            messagebox.showinfo('Анализ', 'Выберите замеры в верхней таблице.')
            return
        try:
            client, gateway = [field.get().strip().lower().replace(',', '.') for field in self.offsets]
            options = dict(client=float(client), gateway=None if gateway in ('авто','auto','') else float(gateway),
                           series=('auto','minute','regular')[self.cadence.current()])
            results = []
            for key in keys:
                r = self.run_map[key]
                if r.get('volatile'):
                    windows = self.volatile
                elif not r['sensor']:
                    windows = self.legacy_csv[r['run']][1]
                else:
                    windows = measurements.compact(self.store.windows(r))
                results.append(measurements.analyze_run(r, windows, self.logs, **options))
        except (ValueError, KeyError, OSError, TypeError, OverflowError) as exc:
            messagebox.showerror('Анализ', 'Проверьте поправки часов и формат записи. '+str(exc)[:120])
            return
        self.clear_reports()
        self.options, self.reports = options, results
        self.focus_run.configure(values=[f"{i} · {date(r['windows'][0]['utc'])} · {r['meta']['label']}"
                                         for i,r in enumerate(results,1)])
        self.focus_run.current(0)
        for control in self.export_buttons:
            control.configure(state='normal')
        self.help.configure(text='В итогах только целые сводки. Замер для хронологии выбирается справа. JSON включает заметки.')
        self.render_tab()

    def render_tab(self):
        if not self.reports:
            return
        n = self.book.index('current')
        panel = self.panels[n]
        for child in panel.winfo_children():
            child.destroy()
        if not n:
            items = [exports.summary(r) for r in self.reports]
            columns = [('Показатель', 340)] + [(f"{i} · {r['Метка']}",235) for i,r in enumerate(items,1)]
            grid = table(panel, columns, horizontal=True, height=5)
            for i, (_,width) in enumerate(columns):
                grid.column(i, minwidth=round(width*panel.winfo_fpixels('1i')/96))
            for k in items[0]:
                tag = ('series',) if k in ('Режим Betty','Сборка Betty','Сборка шлюза','Приём IP, Мбит/с') else ()
                grid.insert('', 'end', values=[k]+[exports.value(item[k]) for item in items], tags=tag)
            return
        active = self.reports[self.focus_run.current()]
        body = (analysis_text.timeline if n == 1 else analysis_text.sessions)(active)
        area = tk.Text(panel, bg=PANEL, fg=INK, wrap='word', font=(FONT,10), relief='flat', padx=12, pady=10, height=6,
                       spacing1=2, selectbackground=SOFT)
        scroll = ttk.Scrollbar(panel, command=area.yview)
        scroll.pack(side='right', fill='y')
        area.configure(yscrollcommand=scroll.set)
        area.pack(fill='both', expand=True)
        for tag,color in [('mark',GOLD),('head',MINT),('event',BLUE)]:
            area.tag_configure(tag, foreground=color, font=(FONT,10,'bold'))
        for line in body:
            tag = ('mark' if '◆' in line or 'Недостоверные' in line else 'event' if '   #' in line else
                   'head' if 'Окно ' in line or line in ('Косвенные признаки','Подтверждённые события журналов',
                       'Гипотезы','Ограничения','Сессии и транспорт') else '')
            area.insert('end', line+'\n', tag)
        area.configure(state='disabled')
        if n == 1:
            self.timeline_view = area
            self.mark_index = '1.0'

    def next_mark(self):
        if not self.reports:
            self.calculate()
        if not self.reports:
            return
        if not self.reports[self.focus_run.current()]['marks']:
            self.help.configure(text='В выбранном замере нет меток.')
            return
        if self.book.index('current') != 1:
            self.book.select(1)
            self.root.after_idle(self.next_mark)
            return
        area = self.timeline_view
        at = area.search('◆', self.mark_index, stopindex='end') or area.search('◆','1.0')
        if at:
            area.yview(at)
            self.mark_index = area.index(at+' +1 lines linestart')

    def export(self, detail):
        ext = '.json' if detail else '.csv'
        path = filedialog.asksaveasfilename(title='Сохранить рассчитанные замеры',
                   initialfile='observer-analysis'+ext, defaultextension=ext, filetypes=[('Отчёт', '*'+ext)])
        if path:
            try:
                exports.save(path, self.reports, detail)
                self.help.configure(text='Сохранено замеров   '+str(len(self.reports))+'   /   '+Path(path).name)
            except (OSError, ValueError) as exc:
                messagebox.showerror('Экспорт', str(exc)[:200])

    def refresh(self):
        self.addresses = sensor.adapters()
        self.kinds = [pktmon.adapter_kind(name) for name, _ in self.addresses]
        self.device.configure(values=[f'{name}   ·   {ip}' for name, ip in self.addresses])
        if self.addresses:
            preferred = next((i for i, kind in enumerate(self.kinds) if kind == 'physical'), 0)
            self.device.current(preferred)
        else:
            self.device.set('Нет активных адаптеров')
        self.adapter_hint()

    def adapter_hint(self, event=None):
        kind = self.kinds[self.device.current()] if self.device.current() >= 0 else 'unknown'
        gateway = sensor.PURPOSES[self.purpose.current()] == 'gateway'
        warning = gateway and kind != 'physical'
        message = ('Для шлюза выберите физический адаптер' if warning else
                   'Фильтр IPv4 выделяет трафик шлюза' if gateway else
                   'Проверьте точку наблюдения' if kind != 'physical' else 'Для записи нужны права администратора')
        self.hint.configure(text=f"{report.ADAPTER[kind]}  ·  {message}", fg=GOLD if warning else MUTED)

    def prepare_betty(self, port, label):
        if not 1 <= port <= 65535 or not LABEL.fullmatch(label):
            raise ValueError('Проверьте порт и метку замера.')
        index, remote = sensor.betty_gateway(port, self.addresses, self.kinds)
        self.device.current(index)
        self.purpose.current(sensor.PURPOSES.index('gateway'))
        self.peer.insert(0, remote)
        self.label.insert(0, label)
        self.betty_preset = port, self.addresses[index], remote
        self.adapter_hint()
        self.hint.configure(text='Физический  ·  Шлюз Betty найден', fg=MINT)

    def reload(self):
        days = int(self.days.get().split()[0])
        if self.active == 3:
            self.reload_runs(days)
        if self.active == 1:
            self.history.delete(*self.history.get_children())
            results = self.store.list(days)
            self.count.configure(text=f'Записей за период    {len(results)}')
            for r in results:
                self.history.insert('', 'end', iid=str(r['id']),
                    values=(date(r['utc']), r['label'], report.context(r), round(r['seconds'], 1), decimal(r['received']/2**20),
                            decimal(r['sent']/2**20), r['flows'], r['rtt'] if r['rtt'] is not None else '—',
                            r['resets'], r['series_count'] if r['series_count'] is not None else '—',
                            report.ratio(r['reviews'], r['eligible']), r['excluded']),
                    tags=('series',) if r['series_count'] else ('review',) if r['reviews'] else ())
        if self.active == 2:
            self.comparison.delete(*self.comparison.get_children())
            for r in self.store.compare(days):
                self.comparison.insert('', 'end', values=(r['label'], report.context(r), 'Один IP' if r['filtered'] else 'Все',
                    r['model'][:8], r['records'], decimal(r['duration']/60), decimal(r['down']),
                    decimal(r['up']), r['resets'], report.ratio(r['repeated'], r['inspected']),
                    report.ratio(r['reviews'], r['eligible']), r['excluded']))

    def replay(self):
        keys = self.history.selection()
        if not keys:
            messagebox.showinfo('История', 'Выберите запись для пересчёта.')
            return
        try:
            data = self.store.replay(int(keys[0]))
        except ValueError:
            messagebox.showerror('История', 'Не удалось прочитать интервал. Проверьте формат записи.')
            return
        self.inspect(data)

    def inspect_node(self, event):
        key = self.nodes.identify_row(event.y)
        if key:
            self.inspect(self.data, selected=int(key))

    def inspect(self, data, selected=None):
        if not data:
            return
        win = tk.Toplevel(self.root, bg=BG)
        win.title('Observer   /   Разбор интервала')
        scale = self.root.winfo_fpixels('1i') / 96
        win.geometry(f'{min(self.root.winfo_screenwidth()-60, int(1040*scale))}x{min(self.root.winfo_screenheight()-90, int(740*scale))}')
        header = tk.Frame(win, bg=BG)
        header.pack(fill='x', padx=18, pady=14)
        text(header, 'Повторный анализ', 14, bold=True).pack(side='left')
        chart = Graph(win)
        chart.samples = data['series']
        chart.markers = [data['utc']+data['seconds']-m['utc'] for m in data.get('marks', [])]
        chart.configure(height=int(122*scale))
        chart.pack(fill='x', padx=18, pady=(0, 9))
        text(header, '↓  Приём', 10, MINT).pack(side='left', padx=(22, 8))
        text(header, '↑  Отдача, Мбит/с', 10, BLUE).pack(side='left')
        area = tk.Text(win, bg=PANEL, fg=INK, font=(FONT, 11), relief='flat', wrap='word',
                       selectbackground=SOFT, padx=12, pady=12, spacing1=4)
        scroll = ttk.Scrollbar(win, command=area.yview)
        scroll.pack(side='right', fill='y')
        area.configure(yscrollcommand=scroll.set)
        area.tag_configure('section', foreground=MINT, font=(FONT, 11, 'bold'), spacing1=8)
        area.tag_configure('flow', foreground=BLUE, font=(FONT, 11, 'bold'))
        area.tag_configure('warning', foreground=GOLD)
        area.pack(fill='both', expand=True, padx=(18, 0), pady=(0, 18))
        current = tk.StringVar(value='v2')
        tcp_only = tk.BooleanVar(value=False)
        repeats_only = tk.BooleanVar(value=False)

        def render(rule):
            current.set(rule)
            area.configure(state='normal')
            area.delete('1.0', 'end')
            body = 'Правила ' + rule + '     /     ' + details(
                data, analyze(data, rule), self.logs, selected=selected, tcp_only=tcp_only.get(),
                repeats_only=repeats_only.get(), options=self.options)
            area.insert('end', body)
            for n, line in enumerate(body.splitlines(), 1):
                if line.startswith(('Правила ', 'Ход TCP ', 'Начало TLS ', 'Журналы ', 'Узел ')):
                    tag = 'section'
                elif line.startswith('    #'):
                    tag = 'flow'
                elif line.startswith(('Старая запись', 'Узлы с неполной', 'Разбор пакетов', 'Захват прерван',
                                      'Повторы ', '    Серия ')):
                    tag = 'warning'
                else:
                    continue
                area.tag_add(tag, f'{n}.0', f'{n}.end')
            if selected:
                position = area.search(f'Узел {selected:03}   /', '1.0')
                if position:
                    area.yview(position)
            area.configure(state='disabled')
        for rule in ('v2', 'v1'):
            button(header, 'Правила ' + rule, lambda r=rule: render(r)).pack(side='right', padx=4)
        tk.Checkbutton(header, text='Только TCP', variable=tcp_only, command=lambda: render(current.get()),
                       font=(FONT, 10), bg=BG, fg=MINT, selectcolor=SOFT,
                       activebackground=BG, activeforeground=INK).pack(side='right', padx=10)
        tk.Checkbutton(header, text='Только повторы', variable=repeats_only, command=lambda: render(current.get()),
                       font=(FONT, 10), bg=BG, fg=GOLD, selectcolor=SOFT,
                       activebackground=BG, activeforeground=INK).pack(side='right', padx=6)
        render('v2')

    def read_logs(self):
        paths = filedialog.askopenfilenames(title='Выберите журналы Betty и/или шлюза',
                    filetypes=[('Журналы', '*.jsonl *.zip *.tar.gz *.tgz'), ('Все файлы', '*')])
        if paths:
            try:
                self.logs = diagnostics.load(paths)
                self.info.configure(text=f'В памяти {len(self.logs)} событий · пропущено {self.logs.skipped}'
                                         f' · дубликатов {self.logs.duplicates}  /  Вкладка «Анализ»')
                self.clear_reports()
                self.reset_logs.pack(side='right', padx=7)
            except Exception as exc:
                messagebox.showerror('Не удалось прочитать журналы', str(exc)[:180])

    def forget_logs(self):
        self.logs = []
        self.clear_reports()
        self.reset_logs.pack_forget()
        self.info.configure(text='Журналы удалены из памяти')

    def clear(self):
        if messagebox.askyesno('Очистить историю', 'Удалить все сохранённые интервалы и метки Observer на этом компьютере?'):
            self.store.clear()
            self.clear_reports()
            self.reload()

    def toggle_capture(self):
        if self.thread:
            self.toggle.configure(state='disabled', text='Остановка…')
            self.mark_button.configure(state='disabled')
            self.stop.set()
            return
        if self.device.current() < 0:
            messagebox.showerror('Сеть', 'Выберите активный адаптер.')
            return
        name, local = self.addresses[self.device.current()]
        purpose = sensor.PURPOSES[self.purpose.current()]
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
            args = [] if getattr(sys, 'frozen', False) else [str(Path(sys.argv[0]).resolve())]
            if self.betty_preset and self.betty_preset[1:] == ((name, local), peer) and purpose == 'gateway':
                args.extend(['--betty-port', str(self.betty_preset[0]), '--label', label])
                if not self.keep.get():
                    args.append('--no-history')
            if messagebox.askyesno('Права администратора', 'Для захвата нужны права администратора. '
                    'Открыть Observer с повышенными правами? Проверьте настройки и нажмите «Начать» в новом окне.'):
                launch = ctypes.windll.shell32.ShellExecuteW
                launch.restype = ctypes.c_void_p
                if (launch(None, 'runas', sys.executable, subprocess.list2cmdline(args), None, 1) or 0) > 32:
                    self.close()
            return
        self.label_value = label
        self.pending_marks.clear()
        self.recent_marks.clear()
        self.volatile.clear()
        self.clear_reports()
        self.last_mark.configure(text='Комментарий до 240 знаков')
        self.chart_label.configure(text='Трафик за 60 секунд')
        self.data, self.previous = None, []
        self.nodes.delete(*self.nodes.get_children())
        self.more.configure(state='disabled')
        self.heading.configure(text='Ожидание трафика')
        self.graph.samples = []
        self.graph.markers = []
        self.graph.draw()
        for item in self.metrics:
            item.configure(text='—')
        self.stop.clear()
        for item in (self.device, self.purpose, self.update_devices, self.peer, self.label, self.save):
            item.configure(state='disabled')
        self.state.configure(text='●   Подключение', fg=GOLD)
        self.toggle.configure(text='Остановить', bg=RED)
        self.thread = threading.Thread(target=self.worker, args=(name, local, peer, purpose), daemon=True)
        self.thread.start()

    def worker(self, name, local, peer, purpose):
        try:
            sensor.collect(local, peer, self.stop, lambda kind, data: self.events.put((kind, data)),
                           adapter_name=name, purpose=purpose,
                           prefix=2048 if peer and purpose == 'gateway' else 256)
        except Exception as exc:
            self.events.put(('error', str(exc)[:240]))
        finally:
            self.events.put(('done', None))

    def display(self, data, final):
        end = data['utc']+data['seconds']
        data['marks'] = [m for m in self.pending_marks if m['utc'] < end]
        self.graph.markers = [end-m['utc'] for m in self.recent_marks+data['marks']]
        if final:
            self.pending_marks = self.pending_marks[len(data['marks']):]
            self.recent_marks = [m for m in self.recent_marks+data['marks'] if end-m['utc'] < 60]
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
        summaries = summarize(data)
        probes = [p for i, flows in summaries.items() if data['peers'][i-1]['quality'] != 'incomplete'
                  for r in flows.values() if (r['paired'] or all(r['payload'])) and r.get('interval')
                  if (p := r['interval']['directions'][0].get('data_ack'))]
        n = sum(p['count'] for p in probes)
        pairs = sum(p['pairs'] for p in probes)
        rtt = exports.value(sum(p['sum_ns'] for p in probes)/1e6/n if n else None)
        jitter = exports.value(sum(p['variation_ns'] for p in probes)/1e6/pairs if pairs else None)
        self.chart_label.configure(text=f'Трафик за 60 секунд    /    Данные ↑ → ACK в окне   ·   RTT {rtt} мс'
                                        f'   ·   джиттер {jitter} мс   ·   {n} отсчётов')
        grouped = {p['node']: p for p in reversed(for_window(data, summaries))}
        for idx, r in sorted(rows, key=lambda x: (x[0] not in grouped, -report.priority(summaries[x[0]]))):
            peer = data['peers'][idx-1]
            partial = peer['quality'] == 'incomplete'
            self.nodes.insert('', 'end', iid=str(idx), values=(f'№ {idx:03}', len(peer['flows']),
               'Неполная запись' if partial else report.brief(summaries[idx], grouped.get(idx)),
               'Вне оценки' if partial else explain(r['verdict']), explain(r['reason'])),
               tags=('series' if idx in grouped else r['verdict'],))
        count = eligible(data)
        status = f"На проверку   {report.ratio(reviews(rows), count)}    /    Вне оценки   {len(rows)-count}    /    {data['seconds']:.0f} с"
        if data.get('repetitions'):
            status += f"    /    Серии   {len(data['repetitions'])}"
        if data['missed'] or data['untracked'] or data['invalid'] or data.get('failed'):
            status += '     /     Неполная запись'
        elif data['unknown_length']:
            status += '     /     Объём приблизительный'
        self.heading.configure(text=status)
        if final and (data['packets'] or data['invalid'] or data['missed'] or data['marks'] or data['failed']):
            if self.keep.get():
                self.store.add(data, self.label_value, rows)
            else:
                self.volatile.extend(measurements.compact([(len(self.volatile)+1, data)]))
            if self.active in (1, 2):
                self.reload()

    def poll(self):
        try:
            while not self.events.empty():
                kind, data = self.events.get_nowait()
                if kind == 'ready':
                    self.time_base = data
                    if not self.stop.is_set():
                        self.mark_button.configure(state='normal')
                    self.state.configure(text='●   Идёт наблюдение', fg=MINT)
                elif kind == 'error':
                    messagebox.showerror('Захват прерван', data)
                elif kind == 'done':
                    self.thread = None
                    self.mark_button.configure(state='disabled')
                    if self.active == 3:
                        self.reload()
                    self.state.configure(text='●   Остановлено', fg=MUTED)
                    self.toggle.configure(state='normal', text='Начать', bg=MINT)
                    self.device.configure(state='readonly')
                    self.purpose.configure(state='readonly')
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


def run(*, betty_port=None, label='Betty', no_history=False):
    ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk()
    try:
        app = App(root, Path(os.environ['LOCALAPPDATA']) / 'RogueObserver' / 'history.sqlite3')
        app.keep.set(not no_history)
        if betty_port is not None:
            app.prepare_betty(betty_port, label)
    except Exception as exc:
        root.withdraw()
        messagebox.showerror('Observer', str(exc)[:240])
        root.destroy()
        return
    root.mainloop()
