// Match the Windows User-Agent that Ferrite passes on the command line.
(() => {
  const getter = (proto, name, get) => Object.defineProperty(proto, name, { get, configurable: true, enumerable: true });
  getter(Navigator.prototype, "platform", () => "Win32");
  // Only present in secure contexts.
  if (!globalThis.NavigatorUAData) return;
  const proto = NavigatorUAData.prototype;
  const { toJSON, getHighEntropyValues } = proto;
  getter(proto, "platform", () => "Windows");
  proto.toJSON = function () {
    return { ...toJSON.call(this), platform: "Windows" };
  };
  proto.getHighEntropyValues = async function (hints) {
    const values = { ...(await getHighEntropyValues.call(this, hints)), platform: "Windows" };
    if ("platformVersion" in values) values.platformVersion = "15.0.0";
    return values;
  };
})();
