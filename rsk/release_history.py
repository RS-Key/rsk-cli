# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Immutable releases signed before the transfer, keyed by their exact tag."""

# SHA-256 of SHA256SUMS and the source commit (not the annotated tag object).
# Only these bytes and revisions may use the previous publisher.
LEGACY_RELEASES = {
    "v0.5.0": (
        "bfadf7e63c23a713aecd5474c66627047ae7a0a9679361d91ef8dbab9b8ec960",
        "174509cbb5cb9552eee2addaa9834b0100457573",
    ),
    "v0.4.11": (
        "296a8cb7ba73822f0b3cc4f36de93c1ee0b10d53fec410cc7243d07676b8c9fa",
        "b26b1b4c1d641d58094efda097090fcde35565e2",
    ),
    "v0.4.10": (
        "a87c24faa618af244ed0d30049bc15bf4e59453030781da8e5159e3329354418",
        "81d8c8cb959a17014beea3f9b85244853707c1b1",
    ),
    "v0.4.9": (
        "86b21d1b82d25f6d75d9dd38afda9ccfe2a8410de7bab2c790d75f8778a0f0d7",
        "680f894935e13331c1189158f636c014a05edd27",
    ),
    "v0.4.8": (
        "34f21a8afdd6dc2ce76b14f0818d85f6ae212cf644728f5a50a9e5e2994f83fd",
        "f41d18f917657c705e9e2c6140c2eda2a400fba9",
    ),
    "v0.4.6": (
        "03c6706df7569c88dcd7f68b6fe35ab793fc314d3634a2ed7f0339433d3354b8",
        "8c26165f8853a55fb8162d3418d8b4e36f2e093a",
    ),
    "v0.4.5": (
        "d25335e21ad66ae95304302b9d497307740f85ef7a94d60ebfb1c0edfc824ad4",
        "5dd4f24e6e77d4fb13fcdc11b50384661abd443e",
    ),
    "v0.4.4": (
        "639d7d1857ef1838c40fe4843694d7eaa11bbe03ff2b0016827436baf47143e7",
        "f28dab9f424609db65f26c5c497484a6445f088e",
    ),
    "v0.4.3": (
        "9f4f5fc563fd296e9c48a2a5beb10d4a4bb5107b8dd3c5a55a525217a894730d",
        "12b097d7139d7b8f60205918ce456982950a46ad",
    ),
    "v0.4.2": (
        "b30df1a2820c6cbe4468eda76357ea943a4a72ccb1922db9480e0bfc53e48c28",
        "f458d753f2a8ba36280f6c740f05259f62c4322e",
    ),
    "v0.4.1": (
        "ee3541d8c166e82557f01d21ad13531e11a0c94d6b805d34a49bc3b59a72ba0f",
        "056b8a9e4f71358b20b0a7ddf45e233cceb09f27",
    ),
    "v0.4.0": (
        "8fbb1afd2238a36389b0dba8c2b90f6712ee431838497948d507ffdca2394ed6",
        "44ea63b52ca0d5424fc82032d7c20f0752fac671",
    ),
    "v0.3.10": (
        "5d8c3c319a393284fbaaa481ec7f543a9f2c0fcc4cee2c5a73779eb153d9dc89",
        "2587c1e7d4da212ffdf4d455d1c37c5f09abf42f",
    ),
    "v0.3.9": (
        "6e9addb490eef4d8415d34e987adbed3e6b04e58df7bfd86e273923db3bc623a",
        "3fec8b070231179112b14a79c5157e36c365aebb",
    ),
    "v0.3.8": (
        "c1d525dea42ed01d7808684975a1c9c473aea3b721215a8fb12cc09376dc7341",
        "fddf2a637bd8fef601e802ae81feba518f46b0db",
    ),
    "v0.3.7": (
        "cbab76835e5b10ab08f0b72a0c39ae2c6a6674faf3638578e895dd71dd41781e",
        "6b311037f79de1a8d90aa5e25b3ee778dade3d28",
    ),
    "v0.3.6": (
        "ffd7057305419f84ba25c10817d14f78b526881607fd73baf8fd45584cf0f7fc",
        "cd1cbf2c9c5f6b557c426f9118d8612958780339",
    ),
    "v0.3.5": (
        "22c545da176a6b242579fe5e65f5e2c24a82c19b82d1c0e152312dfed993a656",
        "1e065c63b0ef1a4368e98d3e98c50af0875c5c51",
    ),
    "v0.3.4": (
        "fb627166061686aed1bcaf1d5289d7781286e2c09ec877cc8c0369fcd2709e77",
        "87e4b7b60b468af01af30d68e55220b0b7db9b0d",
    ),
    "v0.3.3": (
        "7a30185c719af48329a66c497759b4422ef22c78c08c041d5ab57b06d31f4168",
        "022480c35cb7b7cc0196aa7a5be2bdf90b4f9996",
    ),
    "v0.3.2": (
        "392c01570e7e0774214e03b76dbe93caa14cb4493105cc6e62bb6942b5bf339d",
        "5a69622658a8aacc959d210f78b29b3b066bb387",
    ),
    "v0.3.1": (
        "762c1730b3dd5a3f83764ad624914fd5fd7c05b50de64ae807cbc4462e4b1b2a",
        "005f2a5831f024dc09855d3ee90ed5f24fb9de07",
    ),
    "v0.3.0": (
        "6c790a2f77406af0088a1546872bcfa846949557b0d5dcb0b03c5f05c2aaa714",
        "e6d8b60885994c71eaa9ec7f4a213bf7e776d442",
    ),
    "v0.2.8": (
        "0588f4ee1ac7045794a2f8d5f6e3fd714280cd14a9cfc8dc3b3427c0d2c61f49",
        "88fd9758024e03ceb19a4c614f0efd5a5e224657",
    ),
    "v0.2.7": (
        "aebda245e93667dc36e076242e377e6c39bee058f8d078155b1d3b2b8d678c11",
        "d07cd4a01b27e5dcc4ce0f072ae476109a05187e",
    ),
    "v0.2.6": (
        "e683150f4ac4a3e58e46c79b8eafe2e568e5e15a78005ed4cd2c2aef77813da7",
        "87c0d3d7b1a22cf2648d69b16a62622d98355b01",
    ),
    "v0.2.5": (
        "fbea3e70e28d4b3c06b838a40d26d2be3fc6c8219a4d1377f028428121430973",
        "3b4ff04578c494a6f14e5427055186302143bd06",
    ),
    "v0.2.4": (
        "1886666a47763186b8f1dca7c91e1deba713d15998b9c87badf5f51454c11626",
        "0ad913b849a74584377cc073f93251272bf8dd6b",
    ),
    "v0.2.3": (
        "3e87bc38a42c5b191e76ef2f84775d04822f65d59f98b4eef24b36b637c379aa",
        "23558da34cf247b6828a5490aff50d1d8e2d836c",
    ),
    "v0.2.2": (
        "ca5b9f2285decf55e31e65bc9a1f9196d86d7492a1627e117981920c80a9e31b",
        "9c31b83b9e6935b1d1ba2782cf6e96b4a09002ec",
    ),
    "v0.2.0": (
        "8b6150961271036f447cdcc5ec6d2f44d35d67d2d155b3b09a876c874e4f23f5",
        "118cf4d5c1ea3551fcd59d33169ee15d1fdb52b6",
    ),
    "v0.1.0": (
        "b40427f4e892e427b584b9da3dbcbccfa54dc6e4ccd08116b6ecae92d1faa487",
        "2e23b06a236ff6adf69af2426489d082a7ad982e",
    ),
}
