"""Discover compatible TW/KR clients without trusting saved candidate JSON.

The bounded memory cache contains file-verified addresses, never session/input
permissions. Every backend still fingerprints all three files before lookup.
"""
import hashlib
import json
import re
import struct
from collections import OrderedDict
from threading import Lock
from pefile import PEFormatError

from .build_adapters import (BuildAdapter, BuildUnsupported, select_adapter, unity_layout_for,
                             register_located_unity)
from .frame_verification import independently_verified
from .il2cpp_discovery import Build
from .managed_layout_contract import CONTRACT_ID, LAYOUTS

PALETTE = 'MM.Client.Presentation.UI.Instances.StageScene.Dyeing.DyeingPaletteInstanceImpl'
INPUT = 'MM.Client.Framework.InputSystem.MMInputSystem'
DISCOVERY_VERSION = 5
_AUTHORITY = object()
_cache = OrderedDict()
_lock = Lock()


def is_adaptive(adapter):
    return getattr(adapter, '_discovery_authority', None) is _AUTHORITY


def matches_fingerprints(adapter, hashes):
    return (adapter.gameassembly_sha256 == hashes.get('gameassembly')
            and adapter.metadata_sha256 == hashes.get('metadata')
            and adapter.unity_layout.sha256 == hashes.get('unityplayer'))


# Compatibility evidence from the Korean client reported 2026-12-19.
# For any other fingerprint, retain the original ColorStudio contract and locator.
_REVIEWED_KR_HASHES = {'gameassembly': 'e26efab3981dcbf53c88d8e44287126c4e0479a40b67e57ed1ddc248b3c8174c', 'metadata': 'c55dbe2fb461bdcde3920cb2c0fd20bb4f9793a66e686c325b5f1a2795709194', 'unityplayer': 'c43a8be2d125ed0981e964d912c7bd31dc628630df2185a073bf695ffea7e14a'}
_GESTURE = 'MM.Client.Presentation.UI.Controls.Common.TouchGestureRecognizer'

# Exact Input System metadata layout observed for the same reviewed KR files.
# Includes static profiler fields; no runtime offsets are inferred from them.
_UNITY_INPUT_MANAGER = 'UnityEngine.InputSystem.InputManager'
_KR_INPUT_MANAGER_LAYOUT = ('object',
 [('k_InputUpdateProfilerMarker', 0, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputTryFindMatchingControllerMarker', 8, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputAddDeviceMarker', 16, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputRestoreDevicesAfterReloadMarker', 24, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputRegisterCustomTypesMarker', 32, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnBeforeUpdateMarker', 40, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnAfterUpdateMarker', 48, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnSettingsChangeMarker', 56, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnDeviceSettingsChangeMarker', 64, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnEventMarker', 72, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnLayoutChangeMarker', 80, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnDeviceChangeMarker', 88, 'Unity.Profiling.ProfilerMarker'),
  ('k_InputOnActionsChangeMarker', 96, 'Unity.Profiling.ProfilerMarker'),
  ('m_CustomTypesRegistered', 16, 'bool'),
  ('m_LayoutRegistrationVersion', 20, 'int32'),
  ('m_PollingFrequency', 24, 'float32'),
  ('m_InputEventHandledPolicy', 28, 'UnityEngine.InputSystem.LowLevel.InputEventHandledPolicy'),
  ('m_Layouts', 32, '.Collection'),
  ('m_Processors', 96, 'UnityEngine.InputSystem.Utilities.TypeTable'),
  ('m_Interactions', 112, 'UnityEngine.InputSystem.Utilities.TypeTable'),
  ('m_Composites', 128, 'UnityEngine.InputSystem.Utilities.TypeTable'),
  ('m_DevicesCount', 144, 'int32'),
  ('m_Devices', 152, 'UnityEngine.InputSystem.InputDevice[]'),
  ('m_DevicesById',
   160,
   'System.Collections.Generic.Dictionary`2<int32,UnityEngine.InputSystem.InputDevice>'),
  ('m_AvailableDeviceCount', 168, 'int32'),
  ('m_AvailableDevices', 176, '.AvailableDevice[]'),
  ('m_DisconnectedDevicesCount', 184, 'int32'),
  ('m_DisconnectedDevices', 192, 'UnityEngine.InputSystem.InputDevice[]'),
  ('m_UpdateMask', 200, 'UnityEngine.InputSystem.LowLevel.InputUpdateType'),
  ('m_CurrentUpdate', 204, 'UnityEngine.InputSystem.LowLevel.InputUpdateType'),
  ('m_StateBuffers', 208, 'UnityEngine.InputSystem.LowLevel.InputStateBuffers'),
  ('m_ScrollDeltaBehavior', 264, '.ScrollDeltaBehavior'),
  ('m_DeviceChangeListeners',
   272,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action`2<UnityEngine.InputSystem.InputDevice,UnityEngine.InputSystem.InputDeviceChange>>'),
  ('m_DeviceStateChangeListeners',
   352,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action`2<UnityEngine.InputSystem.InputDevice,UnityEngine.InputSystem.LowLevel.InputEventPtr>>'),
  ('m_DeviceFindLayoutCallbacks',
   432,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<UnityEngine.InputSystem.Layouts.InputDeviceFindControlLayoutDelegate>'),
  ('m_DeviceCommandCallbacks',
   512,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<UnityEngine.InputSystem.LowLevel.InputDeviceCommandDelegate>'),
  ('m_LayoutChangeListeners',
   592,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action`2<string,UnityEngine.InputSystem.InputControlLayoutChange>>'),
  ('m_EventListeners',
   672,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action`2<UnityEngine.InputSystem.LowLevel.InputEventPtr,UnityEngine.InputSystem.InputDevice>>'),
  ('m_BeforeUpdateListeners',
   752,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action>'),
  ('m_AfterUpdateListeners',
   832,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action>'),
  ('m_SettingsChangedListeners',
   912,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action>'),
  ('m_ActionsChangedListeners',
   992,
   'UnityEngine.InputSystem.Utilities.CallbackArray`1<System.Action>'),
  ('m_NativeBeforeUpdateHooked', 1072, 'bool'),
  ('m_HaveDevicesWithStateCallbackReceivers', 1073, 'bool'),
  ('m_HasFocus', 1074, 'bool'),
  ('m_DiscardOutOfFocusEvents', 1075, 'bool'),
  ('m_FocusRegainedTime', 1080, 'float64'),
  ('m_InputEventStream', 1088, 'UnityEngine.InputSystem.LowLevel.InputEventStream'),
  ('m_DeviceFindExecuteCommandDelegate',
   1208,
   'UnityEngine.InputSystem.LowLevel.InputDeviceExecuteCommandDelegate'),
  ('m_DeviceFindExecuteCommandDeviceId', 1216, 'int32'),
  ('m_Runtime', 1224, 'UnityEngine.InputSystem.LowLevel.IInputRuntime'),
  ('m_Metrics', 1232, 'UnityEngine.InputSystem.LowLevel.InputMetrics'),
  ('m_Settings', 1288, 'UnityEngine.InputSystem.InputSettings'),
  ('m_OptimizedControlsFeatureEnabled', 1296, 'bool'),
  ('m_ReadValueCachingFeatureEnabled', 1297, 'bool'),
  ('m_ParanoidReadValueCachingChecksEnabled', 1298, 'bool'),
  ('m_Actions', 1304, 'UnityEngine.InputSystem.InputActionAsset'),
  ('m_ShouldMakeCurrentlyUpdatingDeviceCurrent', 1312, 'bool'),
  ('m_StateChangeMonitors', 1320, '.StateChangeMonitorsForDevice[]'),
  ('m_StateChangeMonitorTimeouts',
   1328,
   'UnityEngine.InputSystem.Utilities.InlinedArray`1<.StateChangeMonitorTimeout>')])


def _reviewed_kr_build(hashes):
    return all(hashes.get(key) == value for key, value in _REVIEWED_KR_HASHES.items())


def _layouts_for(hashes):
    if not _reviewed_kr_build(hashes):
        return LAYOUTS
    parent, fields = LAYOUTS[_GESTURE]
    updated = []
    for field in fields:
        if field == ('isRightButton', 72, 'bool'):
            updated.extend((('isMoved', 72, 'bool'),
                            ('isRightButton', 73, 'bool'),
                            ('isRightButtonRotated', 74, 'bool')))
        else:
            updated.append(field)
    # The newer Unity locator also requires proof of the managed native pointer.
    return {**LAYOUTS, _GESTURE: (parent, updated),
            _UNITY_INPUT_MANAGER: _KR_INPUT_MANAGER_LAYOUT,
            'UnityEngine.Object': ('object',
                [('m_CachedPtr', 16, 'IntPtr'),
                 ('OffsetOfInstanceIDInCPlusPlusObject', 0, 'int32'),
                 ('objectIsNullMessage', 0, 'string'),
                 ('cloneDestroyedMessage', 0, 'string')])}


def validate_layout(build, layouts=LAYOUTS, *, collect_all=False):
    """Require unique definitions, including parents and every field's type.

    On the reviewed KR fingerprint, report all discrepancies in one pass.
    No adapter is granted when any layout differs or is missing.
    """
    found = {}
    differences = {}
    for index, (definition, name) in enumerate(build.types):
        if index % 1024 == 0:
            build.check()
        if name not in layouts:
            continue
        if name in found:
            raise ValueError('Ambiguous metadata class: ' + name)
        actual = (build.type_name(definition[4]),
                  [(f['name'], f['offset'], f['type_name']) for f in build.field_offsets(index)])
        if actual != layouts[name]:
            expected_parent, expected_fields = layouts[name]
            actual_parent, actual_fields = actual
            details = dict(expected_parent=expected_parent, actual_parent=actual_parent,
                           missing_or_changed_fields=[f for f in expected_fields if f not in actual_fields],
                           new_or_changed_fields=[f for f in actual_fields if f not in expected_fields],
                           expected_fields=expected_fields, actual_fields=actual_fields)
            if not collect_all:
                raise ValueError('Unsupported managed metadata layout: ' + name +
                                 '; layout_diff=' + json.dumps(details, ensure_ascii=False))
            differences[name] = details
        found[name] = (index, definition)
    missing = layouts.keys() - found.keys()
    if differences:
        raise ValueError('Unsupported managed metadata layouts: ' +
                         ', '.join(sorted(differences)) +
                         '; layout_diffs=' + json.dumps(differences, ensure_ascii=False) +
                         '; missing_classes=' + json.dumps(sorted(missing), ensure_ascii=False))
    if missing:
        raise ValueError('Missing metadata classes: ' + ', '.join(sorted(missing)))
    return found


def _references(build, entry, method_name=None):
    import capstone
    result = set()
    for method in build.methods(*entry):
        build.check()
        if not method['rva'] or method_name is not None and method['name'] != method_name:
            continue
        for instruction in build.instructions(method['rva']):
            for operand in instruction.operands:
                if (operand.type == capstone.x86.X86_OP_MEM
                        and operand.mem.base == capstone.x86.X86_REG_RIP
                        and operand.size == 8 and operand.access & capstone.CS_AC_READ):
                    address = instruction.address + instruction.size + operand.mem.disp
                    section = build.pe.get_section_by_rva(address - build.base)
                    if section is not None and section.Characteristics & 0x80000000 and address % 8 == 0:
                        delta=address-build.base-section.VirtualAddress
                        if delta+8<=section.SizeOfRawData:
                            value=build.u64(address)
                        elif section.SizeOfRawData<=delta and delta+8<=section.Misc_VirtualSize:
                            value=0  # Loader zero-fill; never read unrelated file bytes.
                        else:
                            continue
                        result.add((address - build.base, value, instruction.mnemonic))
    return result


def _class_slot(build, entry):
    marker = 0x20000001 | (entry[1][2] << 1)
    # A marker value can also occur in unrelated code, resources or data.
    # Only a mapped writable slot referenced by this class is evidence.
    # _references verifies pointer width/access, alignment and file backing.
    own = {rva for rva, value, _ in _references(build, entry) if value == marker}
    if len(own) != 1:
        raise ValueError('Ambiguous or unreferenced metadata class slot')
    return own.pop(), marker


def resolve_unity_layout(files, hashes, check=lambda: None):
    """Registered UnityPlayer layout, or one located from the file's static features."""
    known = unity_layout_for(hashes.get('unityplayer'))
    if known is not None:
        return known
    from .unity_layout import locate_unity_layout, UnityEngineUnsupported
    path = files.get('unityplayer') if isinstance(files, dict) else None
    if path is None:
        raise UnityEngineUnsupported(hashes, 'UnityPlayer file unavailable')
    if _reviewed_kr_build(hashes):
        from .unity_layout_reviewed import locate_unity_layout
    try:
        return register_located_unity(locate_unity_layout(path, hashes['unityplayer'], check=check))
    except UnityEngineUnsupported as exc:
        exc.hashes = dict(hashes)
        raise


def discover_adapter(files, hashes, check=lambda: None):
    check()
    unity = resolve_unity_layout(files, hashes, check)
    build = None
    try:
        build = Build(files, hashes, check)
        layouts = _layouts_for(hashes)
        classes = validate_layout(build, layouts, collect_all=_reviewed_kr_build(hashes))
        palette, palette_marker = _class_slot(build, classes[PALETTE])
        input_slot, input_marker = _class_slot(build, classes[INPUT])
        mouse = {rva for rva, value, mnemonic in _references(build, classes['UnityEngine.Input'],
                                                            'get_mousePosition_Injected')
                 if value == 0 and mnemonic == 'mov'}
        if len(mouse) != 1:
            raise ValueError('Ambiguous metadata mouse getter cache')
        evidence = hashlib.sha256(json.dumps(layouts, sort_keys=True).encode()).hexdigest()
        return BuildAdapter('adaptive-v2-' + hashes['gameassembly'][:16], hashes['gameassembly'],
            hashes['metadata'], palette, 'legacy-mouse-v1',
            palette_uninitialized_marker=palette_marker, input_class_rva=input_slot,
            input_class_uninitialized_marker=input_marker, mouse_getter_cache_rva=mouse.pop(),
            capability='diagnostic_only', managed_layout_id=CONTRACT_ID,
            managed_layout_evidence_sha256=evidence, unity_layout=unity, _discovery_authority=_AUTHORITY)
    except (ValueError, IndexError, StopIteration, struct.error, PEFormatError) as exc:
        raise BuildUnsupported(hashes, 'Adaptive build discovery rejected: ' + str(exc)) from exc
    finally:
        if build is not None:
            build.pe.close()


def resolve_adapter(files, hashes, check=lambda: None):
    """Known builds retain their registry; compatible unknown builds relocate."""
    check()
    try:
        return select_adapter(hashes)
    except BuildUnsupported:
        pass
    key = (DISCOVERY_VERSION, *(hashes.get(k) for k in ('gameassembly', 'metadata', 'unityplayer')))
    with _lock:
        cached = _cache.get(key)
        if cached is not None:
            _cache.move_to_end(key)
    if cached is not None:
        check()
        return cached
    adapter = discover_adapter(files, hashes, check)
    check()
    with _lock:
        _cache[key] = adapter
        while len(_cache) > 4:
            _cache.popitem(last=False)
    return adapter


def enable_session_input(backend, baseline, observation, frames):
    """A passive model check plus independent screenshots grants one session.

    Called only after normal IO has checked live geometry and session binding.
    The grant is in memory and is never loaded from a cache or diagnostic file.
    """
    if not is_adaptive(getattr(backend, 'adapter', None)):
        return
    backend._adaptive_input_session = None
    if getattr(backend, '_adaptive_selected_server', None) not in ('tw', 'kr'):
        raise ValueError('Adaptive build requires Taiwan or Korea server selection')
    comparison = baseline.get('capture', {}).get('cpu_comparison', {})
    colors = observation.get('client_hex')
    # The IO caller adds the independently bound checkpoint colors.
    identity = observation.get('process_identity')
    token = observation.get('session_token')
    if (baseline.get('stop_reason') != 'passive_baseline_collected'
            or comparison.get('client_float_hex_equal') is not True
            or comparison.get('float_within_tolerance') is not True
            or observation.get('active') is not True
            or identity != baseline.get('baseline', {}).get('process_identity')
            or token != baseline.get('baseline', {}).get('session_token')
            or backend.process_identity() != identity
            or not isinstance(colors, list) or len(colors) not in (2, 3)
            or any(not isinstance(color,str) or not re.fullmatch('#[0-9A-F]{6}',color) for color in colors)
            or not isinstance(frames, list) or len(frames) != 2
            # Every card verified by text or swatch, at least one by text (see frame_verification).
            or any(not independently_verified(frame, colors) for frame in frames)):
        raise ValueError('Adaptive build requires passive model and independent screenshot HEX verification')
    backend._adaptive_input_session = (backend.adapter, identity, token)


def session_input_allowed(backend):
    grant = getattr(backend, '_adaptive_input_session', None)
    return bool(is_adaptive(getattr(backend, 'adapter', None)) and isinstance(grant,tuple) and len(grant)==3
                and grant[0] is backend.adapter and grant[1] == backend.process_identity())


def require_session_input(backend, observation):
    if not is_adaptive(getattr(backend,'adapter',None)):
        return
    grant=getattr(backend,'_adaptive_input_session',None)
    if (not session_input_allowed(backend) or observation.get('active') is not True
            or grant[1]!=observation.get('process_identity') or grant[2]!=observation.get('session_token')):
        backend._adaptive_input_session=None
        raise ValueError('Adaptive build input session changed; independent verification required')
