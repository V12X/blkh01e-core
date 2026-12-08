// swift-tools-version: 5.10
import PackageDescription

// Linha de comando MÍNIMA sobre o ratchet do núcleo: gen / init / enc / dec, com o estado num
// arquivo JSON. Não é produto: existe para os verificadores em Tools/ conversarem com o código
// Swift por processo separado (Python independente; núcleo de outra versão).
//   swift build -c release --package-path Tools/ratchet-cli
// BLKH01E_CORE_PATH aponta para OUTRA cópia do núcleo (ex.: um worktree da tag 1.8.0).
import Foundation
let otherCore = ProcessInfo.processInfo.environment["BLKH01E_CORE_PATH"]
let core = otherCore ?? "../.."
// Os comandos da pré-chave (initpk / decpk) usam API da 1.11.0: só entram quando a compilação é
// contra ESTA árvore. Contra um núcleo antigo o CLI segue compilando com a API da 1.8.0.
let settings: [SwiftSetting] = otherCore == nil ? [.define("PREKEY")] : []

let package = Package(
    name: "ratchet-cli",
    platforms: [.macOS(.v13)],
    dependencies: [.package(name: "BlackHoleCore", path: core)],
    targets: [
        .executableTarget(name: "rcli",
                          dependencies: [.product(name: "BlackHoleCore", package: "BlackHoleCore")],
                          swiftSettings: settings),
    ]
)
