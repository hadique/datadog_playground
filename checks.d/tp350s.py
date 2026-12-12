import asyncio

from bleak import BleakScanner
from datadog_checks.base import AgentCheck, ConfigurationError


class TP350SCheck(AgentCheck):
    __NAMESPACE__ = "thermopro"

    def check(self, instance):
        mac = instance.get("mac")
        if not mac:
            raise ConfigurationError("`mac` is required")
        mac = mac.upper()
        timeout = float(instance.get("scan_timeout", 20))
        tags = list(instance.get("tags", [])) + ["device_mac:" + mac]

        try:
            reading = asyncio.run(self._scan(mac, timeout))
        except Exception as e:
            self.service_check("can_see_device", AgentCheck.CRITICAL, tags=tags, message=str(e))
            raise

        if not reading:
            self.service_check(
                "can_see_device", AgentCheck.CRITICAL, tags=tags,
                message="No advertisement from %s within %ss" % (mac, timeout),
            )
            return

        temp_c, humidity = reading["temp_c"], reading["humidity"]
        # Sanity guard in case the firmware ever sends a different packet layout
        if not (-40 <= temp_c <= 125) or not (0 <= humidity <= 100):
            self.log.warning("Implausible reading from %s: %sC %s%%", mac, temp_c, humidity)
            self.service_check(
                "can_see_device", AgentCheck.WARNING, tags=tags,
                message="Implausible reading: %sC %s%%" % (temp_c, humidity),
            )
            return

        self.service_check("can_see_device", AgentCheck.OK, tags=tags)
        self.gauge("temperature_c", temp_c, tags=tags)
        self.gauge("temperature_f", round(temp_c * 9 / 5 + 32, 1), tags=tags)
        self.gauge("humidity", humidity, tags=tags)
        self.gauge("rssi", reading["rssi"], tags=tags)
        for name, value in reading.get("unknown", {}).items():
            self.gauge("unknown." + name, value, tags=tags)

    async def _scan(self, mac, timeout):
        found = asyncio.Event()
        result = {}

        def cb(device, adv):
            if device.address.upper() != mac:
                return
            for cid, data in adv.manufacturer_data.items():
                # Bleak splits off the first two payload bytes as a "company ID";
                # this device doesn't send one, so stitch them back together.
                raw = cid.to_bytes(2, "little") + bytes(data)
                if len(raw) < 4:
                    continue
                result["temp_c"] = int.from_bytes(raw[1:3], "little", signed=True) / 10
                result["humidity"] = raw[3]
                result["rssi"] = adv.rssi
                if len(raw) >= 7:
                    result["unknown"] = {"byte4": raw[4], "byte5": raw[5], "byte6": raw[6]}
                found.set()
                return

        async with BleakScanner(cb):
            try:
                await asyncio.wait_for(found.wait(), timeout)
            except asyncio.TimeoutError:
                pass
        return result
