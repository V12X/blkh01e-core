// swift-tools-version: 5.10
import PackageDescription

// Linha de comando MÍNIMA sobre o ratchet do núcleo: gen / init / enc / dec, com o estado num
// arquivo JSON. Não é produto: existe para os verificadores em Tools/ conversarem com o código
// Swift por processo separado (Python independente; núcleo de outra versão).
//   swift build -c release --package-path Tools/ratchet-cli
// BLKH01E_CORE_PATH aponta para OUTRA cópia do núcleo (ex.: um worktree da tag 1.8.0).
import Foundation
let core = ProcessInfo.processInfo.environment["BLKH01E_CORE_PATH"] ?? "../.."

let package = Package(
    name: "ratchet-cli",
    platforms: [.macOS(.v13)],
    dependencies: [.package(name: "BlackHoleCore", path: core)],
    targets: [
        .executableTarget(name: "rcli",
                          dependencies: [.product(name: "BlackHoleCore", package: "BlackHoleCore")]),
    ]
)
