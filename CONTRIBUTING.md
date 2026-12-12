# Как помочь проекту

## Сборка

Ядро — Rust в каталоге `bridge-rs`.

```text
cd bridge-rs
cargo test --locked --lib --bins
cargo build --locked --release --target x86_64-pc-windows-msvc
```

Для статической CRT используйте `RUSTFLAGS="-C target-feature=+crt-static"`, как в CI.

## Перед PR

- `cargo fmt --check`
- `cargo clippy -- -D warnings`
- `cargo test --locked --lib --bins`
- Проверьте, что не добавлены журналы, `tg_secret.txt`, ссылки Telegram и другие секреты.

## Коммиты и PR

- Conventional Commits: `fix:`, `feat:`, `docs:`, `ci:`, `test:`.
- Один PR — одна задача. Опишите проблему, способ проверки и версию Windows.
- Не смешивайте переформатирование и смысловые правки.

## Документация

README короткий, только вход для пользователя. Подробности — в `docs/`. Новые разделы добавляйте туда и ссылайтесь из README.

## Лицензия

Отправляя PR, вы соглашаетесь на распространение кода под MIT.
