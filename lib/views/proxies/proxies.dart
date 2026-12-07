import 'package:bett_box/common/common.dart';
import 'package:bett_box/enum/enum.dart';
import 'package:bett_box/models/common.dart';
import 'package:bett_box/models/config.dart';
import 'package:bett_box/models/profile.dart';
import 'package:bett_box/models/widget.dart';
import 'package:bett_box/providers/providers.dart';
import 'package:bett_box/state.dart';
import 'package:bett_box/views/proxies/common.dart';
import 'package:bett_box/views/proxies/list.dart';
import 'package:bett_box/views/proxies/providers.dart';
import 'package:bett_box/widgets/widgets.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../profiles/managed_options.dart' show showManagedOptions;
import '../profiles/scripts.dart'
    show showGroupSwitchOptions, showScriptCustomOptions;
import 'advanced_settings.dart';
import 'tab.dart';

class ProxiesView extends ConsumerStatefulWidget {
  const ProxiesView({super.key, this.picker = false, this.initialGroup});

  final bool picker;
  final String? initialGroup;

  @override
  ConsumerState<ProxiesView> createState() => _ProxiesViewState();
}

class _ProxiesViewState extends ConsumerState<ProxiesView> {
  final GlobalKey<ProxiesTabViewState> _proxiesTabKey = GlobalKey();
  final GlobalKey<ProxiesListViewState> _proxiesListKey = GlobalKey();
  late final _searchState = AppBarSearchState(onSearch: _onSearch);

  PopupMenuItemData _choice<T>(
    String label,
    IconData icon,
    Iterable<T> choices,
    T current,
    String Function(T) labelOf,
    ValueChanged<T> select,
  ) => PopupMenuItemData(
    label: label,
    icon: icon,
    trailing: Text(labelOf(current)),
    children: [
      for (final choice in choices)
        PopupMenuItemData(
          icon: choice == current ? Icons.check : null,
          label: labelOf(choice),
          onPressed: () {
            if (mounted && choice != current) select(choice);
          },
        ),
    ],
  );

  void _updateStyle(ProxiesStyle Function(ProxiesStyle) update) {
    ref.read(proxiesStyleSettingProvider.notifier).updateState(update);
  }

  List<PopupMenuItemData> _menuItems(ProxiesStyle style, bool hasProviders) {
    final l10n = appLocalizations;
    return [
      _choice(
        l10n.style,
        Icons.view_list,
        ProxiesType.values,
        style.type,
        (type) => type == ProxiesType.tab ? l10n.tab : l10n.list,
        (type) {
          _updateStyle((value) => value.copyWith(type: type));
          globalState.appController.applyListIconStyle();
        },
      ),
      _choice(
        l10n.sort,
        Icons.sort,
        ProxiesSortType.values,
        style.sortType,
        (sort) => switch (sort) {
          ProxiesSortType.none => l10n.defaultText,
          ProxiesSortType.delay => l10n.delay,
          ProxiesSortType.name => l10n.name,
        },
        (sort) {
          _updateStyle((value) => value.copyWith(sortType: sort));
          ref.read(sortNumProvider.notifier).add();
        },
      ),
      _choice(
        l10n.layout,
        Icons.dashboard_outlined,
        ProxiesLayout.values,
        style.layout,
        (layout) => switch (layout) {
          ProxiesLayout.loose => l10n.loose,
          ProxiesLayout.standard => l10n.standard,
          ProxiesLayout.tight => l10n.tight,
        },
        (layout) => _updateStyle((value) => value.copyWith(layout: layout)),
      ),
      _choice(
        l10n.size,
        Icons.text_fields,
        ProxyCardType.values,
        style.cardType,
        (size) => switch (size) {
          ProxyCardType.expand => l10n.expand,
          ProxyCardType.shrink => l10n.shrink,
          ProxyCardType.min => l10n.min,
        },
        (size) => _updateStyle((value) => value.copyWith(cardType: size)),
      ),
      if (style.type == ProxiesType.list)
        _choice(
          l10n.iconStyle,
          Icons.image_outlined,
          ProxiesIconStyle.values,
          style.iconStyle,
          (icon) => switch (icon) {
            ProxiesIconStyle.standard => l10n.standard,
            ProxiesIconStyle.none => l10n.noIcon,
            ProxiesIconStyle.icon => l10n.onlyIcon,
          },
          (icon) => _updateStyle(
            (value) =>
                value.copyWith(iconStyle: icon, hasCustomizedStyle: true),
          ),
        ),
      if (style.type == ProxiesType.list)
        PopupMenuItemData(
          icon: style.autoStickyHeader ? Icons.check : Icons.circle_outlined,
          label: l10n.autoStickyHeader,
          onPressed: () {
            if (!mounted) return;
            _updateStyle(
              (value) =>
                  value.copyWith(autoStickyHeader: !value.autoStickyHeader),
            );
          },
        ),
      PopupMenuItemData(
        icon: style.showHiddenItems ? Icons.check : Icons.circle_outlined,
        label: l10n.showHiddenItems,
        onPressed: () {
          if (!mounted) return;
          _updateStyle(
            (value) => value.copyWith(showHiddenItems: !value.showHiddenItems),
          );
        },
      ),
      PopupMenuItemData(
        icon: style.hideTimeoutProxies ? Icons.check : Icons.circle_outlined,
        label: l10n.hideTimeoutProxies,
        onPressed: () {
          if (!mounted) return;
          _updateStyle(
            (value) =>
                value.copyWith(hideTimeoutProxies: !value.hideTimeoutProxies),
          );
          globalState.appController.addSortNum();
        },
      ),
      if (hasProviders)
        PopupMenuItemData(
          icon: Icons.poll_outlined,
          label: l10n.providers,
          onPressed: () {
            if (!mounted) return;
            showExtend(
              context,
              builder: (_, type) => ProvidersView(type: type),
            );
          },
        ),
      PopupMenuItemData(
        icon: Icons.settings_suggest,
        label: l10n.advancedSettings,
        onPressed: () {
          if (!mounted) return;
          showExtend(
            context,
            builder: (_, type) => AdaptiveSheetScaffold(
              type: type,
              title: l10n.advancedSettings,
              body: const ProxiesAdvancedSettings(),
            ),
          );
        },
      ),
    ];
  }

  List<Widget> _buildActions(ProxiesStyle style, bool hasGroups) {
    final isTab = style.type == ProxiesType.tab;
    final delay = isTab && hasGroups ? _buildDelayAction() : null;
    if (widget.picker) return [?delay];
    final hasProfile = ref.watch(currentProfileIdProvider) != null;
    final hasProviders = ref.watch(
      providersProvider.select((items) => items.isNotEmpty),
    );
    return [
      if (isTab && hasGroups)
        IconButton(
          onPressed: () => _proxiesTabKey.currentState?.scrollToGroupSelected(),
          tooltip: appLocalizations.locate,
          icon: const AppIcon(Icons.adjust, weight: 1),
        ),
      ?delay,
      if (hasProfile)
        IconButton(
          onPressed: _handleCustomOptions,
          icon: const AppIcon(Icons.tune),
          tooltip: appLocalizations.custom,
        ),
      Builder(
        builder: (buttonContext) => IconButton(
          tooltip: appLocalizations.more,
          icon: const AppIcon(Icons.more_vert),
          onPressed: () {
            final box = buttonContext.findRenderObject() as RenderBox;
            showContextMenu(
              context,
              anchor: box.localToGlobal(Offset.zero) & box.size,
              items: _menuItems(style, hasProviders),
            );
          },
        ),
      ),
    ];
  }

  Widget _buildDelayAction() => AnimatedBuilder(
    animation: delayTestCoordinator,
    builder: (_, _) => IconButton(
      tooltip: appLocalizations.startTest,
      onPressed: delayTestCoordinator.isTesting
          ? null
          : () => _proxiesTabKey.currentState?.delayTestCurrentGroup(),
      icon: delayTestCoordinator.isTesting
          ? const SizedBox.square(
              dimension: 18,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const AppIcon(Icons.network_ping),
    ),
  );

  void _collapseAllGroups() {
    _proxiesListKey.currentState?.collapseAll();
  }

  void _onSearch(String value) {
    ref.read(queryProvider.notifier).value = value;
  }

  Future<void> _handleCustomOptions() async {
    final profile = ref.read(currentProfileProvider);
    if (profile?.isManaged ?? false) {
      await showManagedOptions(context);
      return;
    }
    final script = ref.read(currentProfileScriptProvider);
    if (script != null && script.compatible) {
      await showScriptCustomOptions(context, script: script);
      return;
    }
    final profileId = ref.read(currentProfileIdProvider);
    if (profileId != null) {
      await showGroupSwitchOptions(context, profileId: profileId);
    }
  }

  @override
  Widget build(BuildContext context) {
    final style = ref.watch(proxiesStyleSettingProvider);
    final hasGroups = ref.watch(
      currentGroupsStateProvider.select((state) => state.value.isNotEmpty),
    );
    ref.watch(appSettingProvider.select((state) => state.locale));
    return CommonScaffold(
      leading: widget.picker
          ? IconButton(
              tooltip: appLocalizations.close,
              icon: const AppIcon(Icons.close),
              onPressed: () => Navigator.of(context).maybePop(),
            )
          : null,
      actions: _buildActions(style, hasGroups),
      title: appLocalizations.proxies,
      titleWidget: hasGroups && style.type == ProxiesType.tab
          ? GestureDetector(
              onTap: () => _proxiesTabKey.currentState?.scrollToGroupSelected(
                toggle: true,
              ),
              onLongPress: () => _proxiesTabKey.currentState
                  ?.scrollCurrentGroupEdge(bottom: true),
              child: Text(appLocalizations.proxies),
            )
          : null,
      scrollEdgeFade: style.type == ProxiesType.list && !style.autoStickyHeader,
      onAppBarDoubleTap: style.type == ProxiesType.list
          ? _collapseAllGroups
          : null,
      searchState: _searchState,
      body: switch (hasGroups) {
        false => NullStatus(
          label: appLocalizations.noProxy,
          icon: Icons.cloud_off_outlined,
          description: appLocalizations.noProxyDesc,
          action: widget.picker
              ? null
              : FilledButton.tonalIcon(
                  onPressed: globalState.appController.toProfiles,
                  icon: const AppIcon(Icons.add, size: 18),
                  label: Text(appLocalizations.addProfile),
                ),
        ),
        true => switch (style.type) {
          ProxiesType.tab => ProxiesTabView(
            key: _proxiesTabKey,
            initialGroup: widget.initialGroup,
            showTvDelayButton: false,
          ),
          ProxiesType.list => ProxiesListView(
            key: _proxiesListKey,
            initialGroup: widget.initialGroup,
          ),
        },
      },
    );
  }
}
