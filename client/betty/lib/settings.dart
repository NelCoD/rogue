import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'dart:io';
import 'qr.dart';

const cream = Color(0xffffdfbc);
const peach = Color(0xffffa47b);
const dusk = Color(0xff333247);

class Settings extends StatelessWidget {
  const Settings({
    super.key,
    required this.profiles,
    required this.editable,
    required this.direct,
    required this.supportsDirect,
    this.android = false,
    required this.wifi,
    required this.running,
    required this.routeWarning,
    required this.connected,
    required this.error,
    required this.command,
    required this.add,
    required this.busy,
  });
  final bool android,
      editable,
      direct,
      supportsDirect,
      busy,
      connected,
      running;
  final Map<String, dynamic>? wifi;
  final List<Map<String, dynamic>> profiles;
  final String? error, routeWarning;
  final Future<String?> Function(String, [String]) command;
  final VoidCallback add;

  Future<void> remove(
    BuildContext context,
    Map<String, dynamic> profile,
  ) async {
    final routeHint = profile['routeHint'] as String?;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          'Удалить ' + profile['name'] + '?',
          style: const TextStyle(fontSize: 19),
        ),
        content: routeHint == null ? null : Text(routeHint),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Отмена'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Удалить'),
          ),
        ],
      ),
    );
    if (confirmed == true && context.mounted)
      await command('delete', profile['id']);
  }

  Widget profileCard(BuildContext context, int index) {
    final p = profiles[index];
    final routeHint = p['routeHint'] as String?;
    final active = index == 0;
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Material(
        color: active ? const Color(0xff664754) : const Color(0xff464256),
        shape: RoundedRectangleBorder(
          side: BorderSide(color: active ? peach : Colors.white12),
          borderRadius: BorderRadius.circular(20),
        ),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: editable && !active ? () => command('select', p['id']) : null,
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 12),
            child: Row(
              children: [
                CircleAvatar(
                  radius: 19,
                  backgroundColor: active ? peach : Colors.white10,
                  child: Icon(
                    active ? Icons.check_rounded : Icons.pets_rounded,
                    size: 20,
                    color: active ? dusk : cream,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        p['name'],
                        style: const TextStyle(
                          color: cream,
                          fontWeight: FontWeight.w600,
                          fontSize: 16,
                        ),
                      ),
                      if (routeHint != null)
                        Text(
                          routeHint,
                          style: const TextStyle(
                            color: Colors.white70,
                            fontSize: 13,
                          ),
                        ),
                    ],
                  ),
                ),
                if (p['managed'] == true)
                  IconButton(
                    tooltip: 'Обновить маршруты',
                    onPressed: editable
                        ? () => command('refresh', p['id'])
                        : null,
                    icon: const Icon(Icons.sync_rounded, size: 21),
                  ),
                IconButton(
                  tooltip: 'Удалить профиль',
                  onPressed: editable ? () => remove(context, p) : null,
                  icon: const Icon(Icons.delete_outline_rounded, size: 21),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final insets = android ? MediaQuery.paddingOf(context) : EdgeInsets.zero;
    return Container(
      padding: const EdgeInsets.fromLTRB(23, 62, 23, 16) + insets,
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [dusk, Color(0xff453749)],
        ),
      ),
      child: Column(
        children: [
          Expanded(
            child: ListView(
              padding: EdgeInsets.zero,
              children: [
                Row(
                  children: [
                    const Expanded(
                      child: Text(
                        'Профили',
                        style: TextStyle(
                          color: cream,
                          fontSize: 22,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    TextButton.icon(
                      onPressed: editable ? add : null,
                      icon: const Icon(Icons.add_rounded),
                      label: const Text('Добавить'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                for (int i = 0; i < profiles.length; i++)
                  profileCard(context, i),
                if (!android)
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Россия напрямую'),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                    value: supportsDirect && direct,
                    onChanged: editable && supportsDirect
                        ? (checked) =>
                              command('direct', checked! ? 'ru-direct' : 'full')
                        : null,
                  ),
                if (routeWarning != null) ...[
                  Text(routeWarning!, style: const TextStyle(color: peach)),
                  if (editable && supportsDirect)
                    TextButton(
                      onPressed: () => command('direct', 'full'),
                      child: const Text('Сохранить полный режим'),
                    ),
                ],
                if (error != null)
                  Container(
                    margin: const EdgeInsets.only(top: 10),
                    padding: const EdgeInsets.only(
                      left: 16,
                      right: 8,
                      top: 14,
                      bottom: 4,
                    ),
                    decoration: BoxDecoration(
                      color: const Color(0xff603b48),
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text(
                          error!,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(color: Color(0xffffc5b2)),
                        ),
                        Align(
                          alignment: Alignment.centerRight,
                          child: TextButton.icon(
                            onPressed: () =>
                                Clipboard.setData(ClipboardData(text: error!)),
                            icon: const Icon(Icons.copy_rounded, size: 17),
                            label: const Text('Скопировать'),
                          ),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
          ),
          if (wifi != null)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: HotspotTile(
                info: wifi!,
                running: running,
                connected: connected,
                busy: busy,
                command: command,
              ),
            ),
          if (!android) ...[
            const SizedBox(height: 8),
            TextButton.icon(
              onPressed: busy ? null : () => command('export'),
              icon: const Icon(Icons.file_download_outlined, size: 20),
              label: const Text('Выгрузить логи'),
            ),
          ],
        ],
      ),
    );
  }
}

class HotspotTile extends StatefulWidget {
  const HotspotTile({
    super.key,
    required this.info,
    required this.running,
    required this.connected,
    required this.busy,
    required this.command,
  });
  final Map<String, dynamic> info;
  final bool connected, busy, running;
  final Future<String?> Function(String, [String]) command;

  @override
  State<HotspotTile> createState() => _HotspotTileState();
}

class _HotspotTileState extends State<HotspotTile> {
  String? problem;
  bool pending = false;
  bool get active => widget.info['enabled'] == true;
  bool get configured => widget.info['configured'] == true;

  @override
  void didUpdateWidget(HotspotTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!widget.connected && !active) problem = null;
  }

  Future<void> run(String action, [String key = '']) async {
    if (widget.busy || pending) return;
    setState(() {
      pending = true;
      problem = null;
    });
    final error = await widget.command(action, key);
    if (mounted)
      setState(() {
        pending = false;
        problem = error;
      });
  }

  Future<void> editKey({required bool start}) async {
    final key = await showDialog<String>(
      context: context,
      builder: (_) => HotspotPassword(start: start),
    );
    if (!mounted || key == null) return;
    await run(start ? 'wifi-start' : 'wifi-password', key);
  }

  @override
  Widget build(BuildContext context) {
    final available = widget.connected && !widget.busy && !pending;
    final unknown = widget.info['unknown'] == true;
    final error = problem ?? widget.info['problem'] as String?;
    final subtitle = unknown
        ? 'Состояние неизвестно'
        : active
        ? 'home-betty  ·  Устройств ${widget.info["clients"] ?? 0}'
        : widget.connected
        ? 'home-betty'
        : 'Сначала подключите Betty';
    return Material(
      color: active ? const Color(0xff3f504f) : const Color(0xff464256),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: BorderSide(
          color: active ? const Color(0xff82d9b3) : Colors.white12,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 10, 10, 10),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  Icons.wifi_tethering_rounded,
                  color: active ? const Color(0xffa0f4ce) : cream,
                  size: 23,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Точка доступа Wi-Fi',
                        style: TextStyle(
                          fontSize: 15,
                          fontWeight: FontWeight.w600,
                          color: cream,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        subtitle,
                        style: const TextStyle(
                          fontSize: 12,
                          color: Colors.white70,
                        ),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  tooltip: active
                      ? 'Выключите точку для смены пароля'
                      : configured
                      ? 'Изменить пароль Wi-Fi'
                      : 'Задать пароль Wi-Fi',
                  onPressed: available && !active && !unknown
                      ? () => editKey(start: false)
                      : null,
                  icon: const Icon(Icons.key_rounded, size: 21),
                ),
                if (pending)
                  const SizedBox(
                    width: 56,
                    child: Center(
                      child: SizedBox.square(
                        dimension: 20,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                    ),
                  )
                else if (unknown)
                  const Icon(Icons.help_outline_rounded, color: peach)
                else
                  Semantics(
                    label: 'Точка доступа home-betty',
                    child: Switch(
                      value: active,
                      onChanged:
                          available ||
                              (active && widget.running && !widget.busy)
                          ? (on) {
                              if (on && !configured) {
                                editKey(start: true);
                              } else {
                                run(on ? 'wifi-start' : 'wifi-stop');
                              }
                            }
                          : null,
                    ),
                  ),
              ],
            ),
            if (error != null)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(
                  error,
                  style: const TextStyle(
                    fontSize: 13,
                    color: Color(0xffffc5b2),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class HotspotPassword extends StatefulWidget {
  const HotspotPassword({super.key, required this.start});
  final bool start;
  @override
  State<HotspotPassword> createState() => _HotspotPasswordState();
}

class _HotspotPasswordState extends State<HotspotPassword> {
  final input = TextEditingController();
  bool hidden = true;
  String? error;
  @override
  void dispose() {
    input.dispose();
    super.dispose();
  }

  void submit() {
    final text = input.text;
    if (text.length < 8 ||
        text.length > 63 ||
        text.codeUnits.any((c) => c < 32 || c > 126)) {
      setState(
        () =>
            error = 'От 8 до 63 символов. Используйте латиницу, цифры и знаки.',
      );
      return;
    }
    Navigator.pop(context, text);
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 22, vertical: 18),
      scrollable: true,
      title: const Text(
        'Пароль home-betty',
        style: TextStyle(fontSize: 20, color: cream),
      ),
      content: SizedBox(
        width: 340,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Windows сохранит имя сети и пароль мобильного хот-спота.',
            ),
            const SizedBox(height: 18),
            TextField(
              controller: input,
              autofocus: true,
              obscureText: hidden,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              smartQuotesType: SmartQuotesType.disabled,
              smartDashesType: SmartDashesType.disabled,
              onSubmitted: (_) => submit(),
              decoration: InputDecoration(
                labelText: 'Новый пароль Wi-Fi',
                helperText: '8–63 символа, латиница, цифры и знаки',
                helperMaxLines: 2,
                errorText: error,
                errorMaxLines: 3,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                ),
                suffixIcon: IconButton(
                  tooltip: hidden ? 'Показать пароль' : 'Скрыть пароль',
                  onPressed: () => setState(() => hidden = !hidden),
                  icon: Icon(
                    hidden
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Отмена'),
        ),
        FilledButton(
          onPressed: submit,
          child: Text(widget.start ? 'Включить' : 'Сохранить'),
        ),
      ],
    );
  }
}

class AddProfile extends StatefulWidget {
  const AddProfile({super.key, required this.submit, required this.chooseQR});
  final Future<String?> Function() chooseQR;
  final Future<String?> Function(String) submit;

  @override
  State<AddProfile> createState() => _AddProfileState();
}

class _AddProfileState extends State<AddProfile> {
  final input = TextEditingController();
  String? error;
  bool pending = false;

  Future<void> readQR() async {
    setState(() {
      pending = true;
      error = null;
    });
    try {
      final path = await widget.chooseQR();
      if (path == null) return;
      final file = File(path);
      if (await file.length() > 8 * 1024 * 1024) throw const FormatException();
      final text = await decodeInvite(await file.readAsBytes());
      if (mounted) input.text = text;
    } catch (_) {
      if (mounted) error = 'Не удалось прочитать QR-код приглашения';
    } finally {
      if (mounted) setState(() => pending = false);
    }
  }

  @override
  void dispose() {
    input.dispose();
    super.dispose();
  }

  Future<void> submit() async {
    if (pending) return;
    setState(() => pending = true);
    final problem = await widget.submit(input.text.trim());
    if (!mounted) return;
    if (problem == null) {
      Navigator.pop(context);
    } else {
      setState(() {
        error = problem;
        pending = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 22, vertical: 18),
      scrollable: true,
      title: const Text(
        'Добавить профиль',
        style: TextStyle(fontSize: 20, color: cream),
      ),
      content: SizedBox(
        width: 340,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: input,
              autofocus: true,
              obscureText: true,
              enableIMEPersonalizedLearning: false,
              autocorrect: false,
              enableSuggestions: false,
              onSubmitted: (_) => submit(),
              decoration: InputDecoration(
                hintText: 'Профиль или приглашение',
                errorText: error,
                errorMaxLines: 2,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                ),
              ),
            ),
            if (pending) const LinearProgressIndicator(),
            TextButton.icon(
              icon: const Icon(Icons.content_paste_rounded, size: 18),
              label: const Text('Вставить из буфера'),
              onPressed: pending
                  ? null
                  : () async {
                      final text = await Clipboard.getData(
                        Clipboard.kTextPlain,
                      );
                      if (mounted) input.text = text?.text?.trim() ?? '';
                    },
            ),
            if (Platform.isWindows || Platform.isMacOS)
              TextButton.icon(
                icon: const Icon(Icons.qr_code_rounded, size: 19),
                label: const Text('Открыть QR-код'),
                onPressed: pending ? null : readQR,
              ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: pending ? null : () => Navigator.pop(context),
          child: const Text('Отмена'),
        ),
        FilledButton(
          onPressed: pending ? null : submit,
          child: const Text('Добавить'),
        ),
      ],
    );
  }
}
