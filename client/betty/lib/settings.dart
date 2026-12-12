import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'dart:io';
import 'platform.dart';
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
    required this.error,
    required this.command,
    required this.add,
    required this.busy,
  });
  final bool editable, direct, supportsDirect, busy;
  final List<Map<String, dynamic>> profiles;
  final String? error;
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
    return Container(
      padding: const EdgeInsets.fromLTRB(23, 62, 23, 16),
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
          const SizedBox(height: 8),
          TextButton.icon(
            onPressed: busy ? null : () => command('export'),
            icon: const Icon(Icons.file_download_outlined, size: 20),
            label: const Text('Выгрузить логи'),
          ),
        ],
      ),
    );
  }
}

class AddProfile extends StatefulWidget {
  const AddProfile({super.key, required this.submit});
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
      final path = await WindowsVpn.chooseQR();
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
            if (Platform.isWindows)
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
