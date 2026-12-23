"""Tests for integration setup."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING
from unittest.mock import ANY, AsyncMock, call, patch

import pytest
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import (
    CONF_HOST,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_USERNAME,
)
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant.common import MockConfigEntry

from custom_components.ha_smg_emh_casa import async_migrate_entry
from custom_components.ha_smg_emh_casa.api import (
    EMHCASAApiClientAuthenticationError,
    EMHCASAClient,
)
from custom_components.ha_smg_emh_casa.const import (
    CONF_GATEWAY_ID,
    CONF_TLS_CERTIFICATE,
    CONF_TLS_FINGERPRINT,
    CONF_TLS_MODE,
    CONFIG_ENTRY_MINOR_VERSION,
    DOMAIN,
    ISSUE_CERTIFICATE_CHANGED,
    ISSUE_CERTIFICATE_INVALID,
    ISSUE_HTTPS_MIGRATION_FAILED,
    TLS_MODE_PINNED_CERTIFICATE,
    TLS_MODE_TRUSTED_CERTIFICATE,
)
from custom_components.ha_smg_emh_casa.tls import (
    EMHCASATlsConnectionError,
    EMHCASATlsVerificationError,
    GatewayCertificate,
)

from .const import MOCK_API_DATA, MOCK_CONFIG, MOCK_GATEWAY_ID, MOCK_METER_ID

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

OLD_CERTIFICATE = GatewayCertificate(
    pem="old certificate",
    fingerprint="12" * 32,
)
NEW_CERTIFICATE = GatewayCertificate(
    pem="new certificate",
    fingerprint="34" * 32,
)


@pytest.mark.usefixtures("mock_async_get_data")
async def test_setup_and_unload_entry(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
) -> None:
    """The config entry should set up and unload cleanly."""
    mock_config_entry.add_to_hass(hass)

    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    assert mock_config_entry.state is ConfigEntryState.LOADED
    assert mock_config_entry.runtime_data.coordinator.update_interval == timedelta(
        seconds=60
    )

    import_state = hass.states.get(f"sensor.{MOCK_METER_ID}_total_import")
    assert import_state is not None
    assert import_state.state == "1682.6471"
    assert import_state.attributes["device_class"] == "energy"
    assert import_state.attributes["state_class"] == "total_increasing"
    assert import_state.attributes["meter_id"] == MOCK_METER_ID

    export_state = hass.states.get(f"sensor.{MOCK_METER_ID}_total_export")
    assert export_state is not None
    assert export_state.state == "0.1271"
    assert export_state.attributes["meter_id"] == MOCK_METER_ID

    mock_config_entry.runtime_data.coordinator.async_set_updated_data(
        {
            MOCK_METER_ID: {
                **MOCK_API_DATA[MOCK_METER_ID],
                "capture_time": "2026-04-03T18:15:43+02:00",
                "values": [
                    {
                        **MOCK_API_DATA[MOCK_METER_ID]["values"][0],
                        "value": "16826472",
                    },
                    MOCK_API_DATA[MOCK_METER_ID]["values"][1],
                ],
            }
        }
    )
    await hass.async_block_till_done()

    import_state = hass.states.get(f"sensor.{MOCK_METER_ID}_total_import")
    assert import_state is not None
    assert import_state.state == "1682.6472"
    assert import_state.attributes["capture_time"] == "2026-04-03T18:15:43+02:00"

    device_registry = dr.async_get(hass)
    sensor_entity = next(
        device
        for device in dr.async_entries_for_config_entry(
            device_registry, mock_config_entry.entry_id
        )
        if (
            mock_config_entry.domain,
            f"{mock_config_entry.entry_id}_{MOCK_METER_ID}",
        )
        in device.identifiers
    )
    assert sensor_entity.serial_number == MOCK_METER_ID

    assert await hass.config_entries.async_unload(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    assert mock_config_entry.state is ConfigEntryState.NOT_LOADED


async def test_german_sensor_names(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_async_get_data: AsyncMock,
) -> None:
    """German sensor names include the OBIS code for unrecognized readings."""
    hass.config.language = "de"
    meter = MOCK_API_DATA[MOCK_METER_ID]
    other_code = "0100100700ff"
    mock_async_get_data.return_value = {
        MOCK_METER_ID: {
            **meter,
            "values": [
                *meter["values"],
                {"logical_name": f"{other_code}.{MOCK_METER_ID}.sm", "value": "1"},
            ],
        },
    }
    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    assert {
        state.attributes["friendly_name"] for state in hass.states.async_all("sensor")
    } == {
        f"{MOCK_METER_ID} Netzbezug gesamt",
        f"{MOCK_METER_ID} Netzeinspeisung gesamt",
        f"{MOCK_METER_ID} Messwert {other_code}",
    }


@pytest.mark.usefixtures("mock_async_get_data")
@pytest.mark.parametrize(
    ("language", "expected_import_name"),
    [("de", "Netzbezug gesamt"), ("en", "Total import"), ("fr", "Total import")],
)
async def test_upgrade_preserves_registered_sensors(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    language: str,
    expected_import_name: str,
) -> None:
    """Reuse pre-translation entity IDs and respect names assigned by the user."""
    hass.config.language = language
    mock_config_entry.add_to_hass(hass)
    registry = er.async_get(hass)
    legacy_import, legacy_export = (
        registry.async_get_or_create(
            "sensor",
            DOMAIN,
            f"{mock_config_entry.entry_id}_{MOCK_METER_ID}_{code}.{MOCK_METER_ID}.sm",
            config_entry=mock_config_entry,
            object_id_base=f"{MOCK_METER_ID} {name}",
            original_name=name,
            has_entity_name=True,
        )
        for code, name in (
            ("0100010800ff", "Total import"),
            ("0100020800ff", "Total export"),
        )
    )
    custom_export = registry.async_update_entity(
        legacy_export.entity_id, new_entity_id="sensor.rooftop_export", name="PV export"
    )

    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    assert {
        entry.entity_id: entry.id
        for entry in er.async_entries_for_config_entry(
            registry, mock_config_entry.entry_id
        )
    } == {
        legacy_import.entity_id: legacy_import.id,
        custom_export.entity_id: legacy_export.id,
    }
    import_state = hass.states.get(legacy_import.entity_id)
    export_state = hass.states.get(custom_export.entity_id)
    assert import_state is not None
    assert export_state is not None
    assert (
        import_state.attributes["friendly_name"]
        == f"{MOCK_METER_ID} {expected_import_name}"
    )
    assert registry.async_get(custom_export.entity_id).name == "PV export"
    assert export_state.attributes["friendly_name"] == f"{MOCK_METER_ID} PV export"


@pytest.mark.usefixtures("mock_async_get_data")
async def test_setup_uses_option_overrides_for_connection_details(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
) -> None:
    """The runtime client should use connection settings saved in options."""
    updated_value = f"{MOCK_CONFIG[CONF_PASSWORD]}-updated"

    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        options={
            CONF_HOST: "198.51.100.20",
            CONF_USERNAME: "updated-user@example.com",
            CONF_PASSWORD: updated_value,
            CONF_SCAN_INTERVAL: 45,
        },
    )

    with patch(
        "custom_components.ha_smg_emh_casa.EMHCASAClient",
        wraps=EMHCASAClient,
    ) as client_class:
        assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()

    client_class.assert_called_once_with(
        host="198.51.100.20",
        username="updated-user@example.com",
        password=updated_value,
        client=ANY,
    )
    assert mock_config_entry.runtime_data.coordinator.update_interval == timedelta(
        seconds=45
    )


@pytest.mark.usefixtures("mock_async_get_data")
async def test_setup_uses_meter_id_as_serial_number_without_gateway_id(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
) -> None:
    """Meter devices should keep their own serial number without gateway metadata."""
    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        data={
            key: value
            for key, value in mock_config_entry.data.items()
            if key != "gateway_id"
        },
        unique_id="192-0-2-25",
    )

    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    device_registry = dr.async_get(hass)
    sensor_entity = next(
        device
        for device in dr.async_entries_for_config_entry(
            device_registry, mock_config_entry.entry_id
        )
        if (
            mock_config_entry.domain,
            f"{mock_config_entry.entry_id}_{MOCK_METER_ID}",
        )
        in device.identifiers
    )
    assert sensor_entity.serial_number == MOCK_METER_ID


async def test_auth_failure_starts_reauth_flow(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
) -> None:
    """An authentication failure should start an actionable reauth flow."""
    mock_config_entry.add_to_hass(hass)

    with patch(
        "custom_components.ha_smg_emh_casa.api.EMHCASAClient.async_get_data",
        new=AsyncMock(
            side_effect=EMHCASAApiClientAuthenticationError("Invalid credentials"),
        ),
    ):
        assert not await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()

    assert mock_config_entry.state is ConfigEntryState.SETUP_ERROR
    reauth_flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert len(reauth_flows) == 1
    reauth_flow = reauth_flows[0]
    context = reauth_flow.get("context", {})
    assert context.get("source") == "reauth"
    assert context.get("entry_id") == mock_config_entry.entry_id
    assert reauth_flow.get("step_id") == "reauth_confirm"


async def test_migration_uses_trusted_mode_when_normal_verification_succeeds(
    hass: HomeAssistant,
) -> None:
    """Existing entries should prefer normal certificate verification."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Legacy gateway",
        data={key: value for key, value in MOCK_CONFIG.items() if key != CONF_TLS_MODE},
        unique_id=MOCK_GATEWAY_ID,
        minor_version=1,
    )
    entry.add_to_hass(hass)
    ir.async_create_issue(
        hass,
        DOMAIN,
        f"{ISSUE_HTTPS_MIGRATION_FAILED}_{entry.entry_id}",
        is_fixable=False,
        is_persistent=True,
        severity=ir.IssueSeverity.ERROR,
        translation_key=ISSUE_HTTPS_MIGRATION_FAILED,
        translation_placeholders={"entry_title": entry.title},
    )

    with (
        patch(
            "custom_components.ha_smg_emh_casa.async_test_trusted_certificate",
            new=AsyncMock(),
        ) as trusted_probe,
        patch(
            "custom_components.ha_smg_emh_casa.persistent_notification.async_create"
        ) as create_notification,
    ):
        assert await async_migrate_entry(hass, entry)

    assert entry.minor_version == CONFIG_ENTRY_MINOR_VERSION
    assert entry.data[CONF_TLS_MODE] == TLS_MODE_TRUSTED_CERTIFICATE
    assert CONF_TLS_CERTIFICATE not in entry.data
    trusted_probe.assert_awaited_once_with(MOCK_CONFIG[CONF_HOST])
    create_notification.assert_called_once()
    assert (
        ir.async_get(hass).async_get_issue(
            DOMAIN,
            f"{ISSUE_HTTPS_MIGRATION_FAILED}_{entry.entry_id}",
        )
        is None
    )


async def test_migration_falls_back_to_pinning_without_credentials(
    hass: HomeAssistant,
) -> None:
    """An untrusted existing endpoint should be pinned before authentication."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Legacy gateway",
        data={key: value for key, value in MOCK_CONFIG.items() if key != CONF_TLS_MODE},
        unique_id=MOCK_GATEWAY_ID,
        minor_version=1,
    )
    entry.add_to_hass(hass)

    with (
        patch(
            "custom_components.ha_smg_emh_casa.async_test_trusted_certificate",
            new=AsyncMock(side_effect=EMHCASATlsVerificationError("self-signed")),
        ),
        patch(
            "custom_components.ha_smg_emh_casa.async_probe_certificate",
            new=AsyncMock(return_value=OLD_CERTIFICATE),
        ) as certificate_probe,
    ):
        assert await async_migrate_entry(hass, entry)

    assert entry.data[CONF_TLS_MODE] == TLS_MODE_PINNED_CERTIFICATE
    assert entry.data[CONF_TLS_CERTIFICATE] == OLD_CERTIFICATE.pem
    assert entry.data[CONF_TLS_FINGERPRINT] == OLD_CERTIFICATE.fingerprint
    assert certificate_probe.await_args_list == [
        call(MOCK_CONFIG[CONF_HOST]),
        call(MOCK_CONFIG[CONF_HOST], OLD_CERTIFICATE.pem),
    ]


async def test_migration_upgrades_explicit_http_address(hass: HomeAssistant) -> None:
    """A legacy HTTP URL should be normalized when its HTTPS endpoint works."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Legacy gateway",
        data={
            **{
                key: value for key, value in MOCK_CONFIG.items() if key != CONF_TLS_MODE
            },
            CONF_HOST: "http://192.0.2.25",
        },
        unique_id=MOCK_GATEWAY_ID,
        minor_version=1,
    )
    entry.add_to_hass(hass)

    with patch(
        "custom_components.ha_smg_emh_casa.async_test_trusted_certificate",
        new=AsyncMock(),
    ):
        assert await async_migrate_entry(hass, entry)

    assert entry.data[CONF_HOST] == MOCK_CONFIG[CONF_HOST]
    assert entry.data[CONF_TLS_MODE] == TLS_MODE_TRUSTED_CERTIFICATE


async def test_migration_failure_creates_https_repair(hass: HomeAssistant) -> None:
    """Migration should fail without sending credentials when HTTPS is unavailable."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Legacy gateway",
        data={
            **{
                key: value for key, value in MOCK_CONFIG.items() if key != CONF_TLS_MODE
            },
            CONF_HOST: "http://192.0.2.25",
        },
        unique_id=MOCK_GATEWAY_ID,
        minor_version=1,
    )
    entry.add_to_hass(hass)

    with patch(
        "custom_components.ha_smg_emh_casa.async_test_trusted_certificate",
        new=AsyncMock(side_effect=EMHCASATlsConnectionError("offline")),
    ):
        assert not await async_migrate_entry(hass, entry)

    issue = ir.async_get(hass).async_get_issue(
        DOMAIN,
        f"{ISSUE_HTTPS_MIGRATION_FAILED}_{entry.entry_id}",
    )
    assert issue is not None
    assert issue.is_persistent
    assert entry.data[CONF_HOST] == "http://192.0.2.25"
    assert entry.minor_version == 1


@pytest.mark.parametrize("verification_fails", [False, True])
async def test_changed_pinned_certificate_creates_fixable_repair(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    *,
    verification_fails: bool,
) -> None:
    """A rejected replacement certificate should create an actionable Repair."""
    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        data={
            **dict(mock_config_entry.data),
            CONF_TLS_MODE: TLS_MODE_PINNED_CERTIFICATE,
            CONF_TLS_CERTIFICATE: OLD_CERTIFICATE.pem,
            CONF_TLS_FINGERPRINT: OLD_CERTIFICATE.fingerprint,
        },
    )
    http_client = AsyncMock()
    get_data = AsyncMock()

    with (
        patch(
            "custom_components.ha_smg_emh_casa.create_httpx_client",
            return_value=http_client,
        ),
        patch(
            "custom_components.ha_smg_emh_casa.api.EMHCASAClient.async_get_data",
            new=get_data,
        ),
        patch(
            "custom_components.ha_smg_emh_casa.coordinator.async_probe_certificate",
            new=AsyncMock(
                side_effect=(
                    [EMHCASATlsVerificationError("untrusted"), NEW_CERTIFICATE]
                    if verification_fails
                    else [NEW_CERTIFICATE]
                ),
            ),
        ) as probe,
    ):
        assert not await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()

    issue = ir.async_get(hass).async_get_issue(
        DOMAIN,
        f"{ISSUE_CERTIFICATE_CHANGED}_{mock_config_entry.entry_id}",
    )
    assert issue is not None
    assert issue.is_fixable
    assert issue.data == {
        "entry_id": mock_config_entry.entry_id,
        "new_fingerprint": NEW_CERTIFICATE.fingerprint,
    }
    get_data.assert_not_awaited()
    http_client.aclose.assert_awaited_once()
    expected_probes = [call(MOCK_CONFIG[CONF_HOST], OLD_CERTIFICATE.pem)]
    if verification_fails:
        expected_probes.append(call(MOCK_CONFIG[CONF_HOST]))
    assert probe.await_args_list == expected_probes


async def test_migration_rejects_invalid_candidate(hass: HomeAssistant) -> None:
    """Legacy migration must verify a discovered pin before saving it."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Legacy gateway",
        data={key: value for key, value in MOCK_CONFIG.items() if key != CONF_TLS_MODE},
        minor_version=1,
    )
    entry.add_to_hass(hass)
    with (
        patch(
            "custom_components.ha_smg_emh_casa.async_test_trusted_certificate",
            new=AsyncMock(side_effect=EMHCASATlsVerificationError("self-signed")),
        ),
        patch(
            "custom_components.ha_smg_emh_casa.async_probe_certificate",
            new=AsyncMock(
                side_effect=[
                    OLD_CERTIFICATE,
                    EMHCASATlsVerificationError("certificate has expired"),
                ]
            ),
        ),
    ):
        assert not await async_migrate_entry(hass, entry)
    assert CONF_TLS_CERTIFICATE not in entry.data
    assert entry.minor_version == 1
    assert (
        ir.async_get(hass).async_get_issue(
            DOMAIN, f"{ISSUE_HTTPS_MIGRATION_FAILED}_{entry.entry_id}"
        )
        is not None
    )


async def test_unchanged_pinned_certificate_allows_authenticated_poll(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_async_get_data: AsyncMock,
) -> None:
    """The exact valid remembered certificate should allow data retrieval."""
    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        data={
            **dict(mock_config_entry.data),
            CONF_TLS_MODE: TLS_MODE_PINNED_CERTIFICATE,
            CONF_TLS_CERTIFICATE: OLD_CERTIFICATE.pem,
            CONF_TLS_FINGERPRINT: OLD_CERTIFICATE.fingerprint,
        },
    )
    http_client = AsyncMock()

    with (
        patch(
            "custom_components.ha_smg_emh_casa.create_httpx_client",
            return_value=http_client,
        ),
        patch(
            "custom_components.ha_smg_emh_casa.coordinator.async_probe_certificate",
            new=AsyncMock(return_value=OLD_CERTIFICATE),
        ) as probe,
    ):
        assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()

    probe.assert_awaited_once_with(MOCK_CONFIG[CONF_HOST], OLD_CERTIFICATE.pem)
    mock_async_get_data.assert_awaited_once()

    assert await hass.config_entries.async_unload(mock_config_entry.entry_id)
    http_client.aclose.assert_awaited_once()


async def test_pinned_probe_connection_failure_blocks_authenticated_poll(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_async_get_data: AsyncMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Probe connection failures should retry without sending credentials."""
    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        data={
            **dict(mock_config_entry.data),
            CONF_TLS_MODE: TLS_MODE_PINNED_CERTIFICATE,
            CONF_TLS_CERTIFICATE: OLD_CERTIFICATE.pem,
            CONF_TLS_FINGERPRINT: OLD_CERTIFICATE.fingerprint,
        },
    )
    http_client = AsyncMock()

    with (
        patch(
            "custom_components.ha_smg_emh_casa.create_httpx_client",
            return_value=http_client,
        ),
        patch(
            "custom_components.ha_smg_emh_casa.coordinator.async_probe_certificate",
            new=AsyncMock(side_effect=EMHCASATlsConnectionError("offline")),
        ),
    ):
        assert not await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()

    assert mock_config_entry.state is ConfigEntryState.SETUP_RETRY
    assert "offline" in caplog.text
    assert "Unexpected error fetching" not in caplog.text
    mock_async_get_data.assert_not_awaited()
    http_client.aclose.assert_awaited_once()


async def test_invalid_unchanged_pinned_certificate_creates_nonfixable_repair(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
) -> None:
    """An invalid remembered certificate must fail verification before credentials."""
    expired = GatewayCertificate(
        pem=OLD_CERTIFICATE.pem,
        fingerprint=OLD_CERTIFICATE.fingerprint,
    )
    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        data={
            **dict(mock_config_entry.data),
            CONF_TLS_MODE: TLS_MODE_PINNED_CERTIFICATE,
            CONF_TLS_CERTIFICATE: OLD_CERTIFICATE.pem,
            CONF_TLS_FINGERPRINT: OLD_CERTIFICATE.fingerprint,
        },
    )
    http_client = AsyncMock()
    get_data = AsyncMock()

    with (
        patch(
            "custom_components.ha_smg_emh_casa.create_httpx_client",
            return_value=http_client,
        ),
        patch(
            "custom_components.ha_smg_emh_casa.api.EMHCASAClient.async_get_data",
            new=get_data,
        ),
        patch(
            "custom_components.ha_smg_emh_casa.coordinator.async_probe_certificate",
            new=AsyncMock(
                side_effect=[
                    EMHCASATlsVerificationError("certificate has expired"),
                    expired,
                ]
            ),
        ),
    ):
        assert not await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()

    issue = ir.async_get(hass).async_get_issue(
        DOMAIN,
        f"{ISSUE_CERTIFICATE_INVALID}_{mock_config_entry.entry_id}",
    )
    assert issue is not None
    assert not issue.is_fixable
    assert issue.translation_placeholders is not None
    assert issue.translation_placeholders == {
        "entry_title": mock_config_entry.title,
        "fingerprint": OLD_CERTIFICATE.formatted_fingerprint,
    }
    assert issue.data == {"entry_id": mock_config_entry.entry_id}
    get_data.assert_not_awaited()
    http_client.aclose.assert_awaited_once()


@pytest.mark.parametrize("minor_version", [2, 3])
async def test_entry_migration_preserves_configuration(
    hass: HomeAssistant,
    minor_version: int,
) -> None:
    """Entries with current TLS settings only need their version updated."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="My electricity gateway",
        data={
            **MOCK_CONFIG,
            CONF_TLS_MODE: TLS_MODE_PINNED_CERTIFICATE,
            CONF_TLS_CERTIFICATE: OLD_CERTIFICATE.pem,
            CONF_TLS_FINGERPRINT: OLD_CERTIFICATE.fingerprint,
            CONF_GATEWAY_ID: MOCK_GATEWAY_ID,
        },
        options={CONF_USERNAME: "effective-user"},
        unique_id=MOCK_GATEWAY_ID,
        minor_version=minor_version,
    )
    entry.add_to_hass(hass)
    original_data, original_options = dict(entry.data), dict(entry.options)
    with patch(
        "custom_components.ha_smg_emh_casa._async_migrate_tls", new=AsyncMock()
    ) as migrate_tls:
        assert await async_migrate_entry(hass, entry)
    migrate_tls.assert_not_awaited()
    assert entry.minor_version == CONFIG_ENTRY_MINOR_VERSION
    assert entry.title == "My electricity gateway"
    assert entry.data == original_data
    assert entry.options == original_options
    assert entry.unique_id == MOCK_GATEWAY_ID


async def test_two_accounts_poll_and_unload_independently(hass: HomeAssistant) -> None:
    """Separate users retain independent clients, coordinators and meter devices."""
    entries = [
        MockConfigEntry(
            domain=DOMAIN,
            title=f"{MOCK_GATEWAY_ID} (user-{index})",
            data={
                **MOCK_CONFIG,
                CONF_GATEWAY_ID: MOCK_GATEWAY_ID,
                CONF_USERNAME: f"user-{index}",
                CONF_SCAN_INTERVAL: 60 + index,
            },
            unique_id=f"account-{index}",
            minor_version=CONFIG_ENTRY_MINOR_VERSION,
        )
        for index in range(2)
    ]
    with patch(
        "custom_components.ha_smg_emh_casa.api.EMHCASAClient.async_get_data",
        new=AsyncMock(return_value=MOCK_API_DATA),
    ):
        for entry in entries:
            entry.add_to_hass(hass)
            assert await hass.config_entries.async_setup(entry.entry_id)
            await hass.async_block_till_done()
    first, second = entries
    assert first.runtime_data.client is not second.runtime_data.client
    assert first.runtime_data.coordinator is not second.runtime_data.coordinator
    for index, entry in enumerate(entries):
        assert entry.runtime_data.coordinator.update_interval == timedelta(
            seconds=60 + index
        )
    registry = er.async_get(hass)
    entities = [
        er.async_entries_for_config_entry(registry, entry.entry_id) for entry in entries
    ]
    assert (
        len(entities[0])
        == len(entities[1])
        == len(MOCK_API_DATA[MOCK_METER_ID]["values"])
    )
    assert {entity.unique_id for entity in entities[0]}.isdisjoint(
        entity.unique_id for entity in entities[1]
    )
    device_registry = dr.async_get(hass)
    devices = [
        dr.async_entries_for_config_entry(device_registry, entry.entry_id)
        for entry in entries
    ]
    assert devices[0][0].id != devices[1][0].id
    second_state = hass.states.get(entities[1][0].entity_id)
    assert second_state is not None
    previous_state = second_state.state
    first.runtime_data.coordinator.async_set_updated_data({})
    await hass.async_block_till_done()
    assert hass.states.get(entities[1][0].entity_id).state == previous_state
    with (
        patch.object(
            first.runtime_data.client, "async_close", new=AsyncMock()
        ) as close_first,
        patch.object(
            second.runtime_data.client, "async_close", new=AsyncMock()
        ) as close_second,
    ):
        assert await hass.config_entries.async_unload(first.entry_id)
        await hass.async_block_till_done()
        close_first.assert_awaited_once()
        close_second.assert_not_awaited()
    assert second.state is ConfigEntryState.LOADED
    second.runtime_data.coordinator.async_set_updated_data(MOCK_API_DATA)
    await hass.async_block_till_done()
    assert hass.states.get(entities[1][0].entity_id).state == previous_state
    assert await hass.config_entries.async_unload(second.entry_id)
