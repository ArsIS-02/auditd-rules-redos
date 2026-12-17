# SELinux: типовые отказы в лаборатории и порядок исправления

Дата внедрения: 17.12.2026. Хосты: wazuh, wazuh-homelab, redosrp16, homeserver, redos-raspi (RED OS 7/8, Enforcing).

## Быстрый старт

```bash
# 1. Найти отказы (см. раздел про баг ausearch — используем grep)
grep -h 'type=AVC' /var/log/audit/audit.log* 2>/dev/null | tail -20
zgrep -h 'type=AVC' /var/log/audit/audit.log.*.gz 2>/dev/null | tail -20

# 2. Собрать модуль из отказов конкретного процесса
grep -h 'comm="portainer"' /var/log/audit/audit.log* | audit2allow -M mymodule
sudo semodule -i mymodule.pp

# 3. Проверить, что новых отказов нет (подождать 1-2 цикла опроса агента)
grep -h 'comm="portainer"' /var/log/audit/audit.log | tail -5
```

## Баг: ausearch на RED OS не находит события

**Симптом:** `ausearch -m avc` и `ausearch -m avc -ts 12/16/2026` возвращают
`<no matches>` / 0, хотя `grep type=AVC /var/log/audit/audit.log` показывает
свежие отказы, и auditd работает (`auditctl -s` → enabled 1).

**Обходной путь:** работать напрямую через `grep`/`zgrep` по
`/var/log/audit/audit.log*`. Все процедуры ниже построены на этом.

## Паттерн 1 (самый частый): Portainer → podman.sock

Поток алертов «LNX - Отказ SELinux (AVC)» comm=portainer шёл непрерывно
на всех хостах с Portainer, по одному отказу за цикл опроса (~5 мин).

Отказ **двухслойный** — после разрешения первого слоя всплывает второй:

1. `avc: denied { write } comm="portainer" name="podman.sock" tclass=sock_file`
   tcontext=`var_run_t` (сокет /run/podman/) или `user_tmp_t` (/run/user/1000/podman/).
2. `avc: denied { connectto } comm="portainer" path="/run/.../podman.sock"
   tclass=unix_stream_socket` tcontext=`container_runtime_t`.

**Исправление** (модули ставить по очереди, из свежих отказов каждого слоя):

```bash
# слой 1: write к sock-файлу
grep -h 'comm="portainer"' /var/log/audit/audit.log* | grep -v connectto \
  | audit2allow -M portainer_podman_sock
sudo semodule -i portainer_podman_sock.pp

# дождаться следующего цикла опроса (5-6 мин), проверить, что всплыл connectto,
# затем слой 2
grep -h 'comm="portainer"' /var/log/audit/audit.log | grep connectto \
  | audit2allow -M portainer_connect
sudo semodule -i portainer_connect.pp
```

Содержимое модулей:

```te
# portainer_podman_sock
allow container_t var_run_t:sock_file write;      # + user_tmp_t где сокет в /run/user/1000
# portainer_connect
allow container_t container_runtime_t:unix_stream_socket connectto;
```

**Примечание по безопасности:** это осознанное ослабление для тестовой
лаборатории — любой контейнер с container_t получает доступ к сокету Podman
хоста (= управление контейнерами). В продуктиве использовать отдельный
сокет с меткой `container_var_run_t` и строгий MCS.

## Паттерн 2: systemd не читает PID-файл агента Wazuh

```
avc: denied { read } comm="systemd" name="wazuh-agentd.pid" tclass=file
scontext=init_t tcontext=var_t
```

Причина: `PIDFile=/var/ossec/var/run/wazuh-agentd.pid` лежит в нестандартном
каталоге, помеченном `var_t` вместо `var_run_t`. systemd (init_t) каждую
минуту не может прочитать pid-файл → поток отказов.

**Исправление — метка, а не политика** (root cause, ослабления нет):

```bash
semanage fcontext -a -t var_run_t '/var/ossec/var/run(/.*)?'   # если ещё не добавлено
restorecon -R /var/ossec/var/run
ls -laZ /var/ossec/var/run/    # проверка: var_run_t
```

## Паттерн 3: rsyslog слушает нестандартный порт

```
avc: denied { name_bind } comm="rsyslogd" src=1514 tclass=udp_socket
scontext=syslogd_t tcontext=unreserved_port_t
```

Исправление — привязка порта к типу:

```bash
sudo semanage port -a -t syslogd_port_t -p udp 1514   # или -m, если порт уже типизирован
```

## Паттерн 4: шумные переходы при загрузке модулей ядра

```
avc: denied { rlimitinh / noatsecure } comm="modprobe"/"kworker/..."
scontext=kernel_t tcontext=kmod_t tclass=process
```

Это переходный шум при `modprobe`, не инцидент. Подавляется dontaudit-модулем:

```bash
grep -h 'tcontext=system_u:system_r:kmod_t' /var/log/audit/audit.log* \
  | grep -E 'rlimitinh|noatsecure' | audit2allow -D -M kernel_kmod_quiet
sudo semodule -i kernel_kmod_quiet.pp
```

## Паттерн 5: переходные шумы sshd (не чинить)

При каждом SSH-входе на RED OS: `siginh`/`noatsecure` от sshd_t/sshd-session
к unconfined_t/chkpwd_t. Это нормальная работа сессий, алертами не является,
политикой не лечится — игнорировать.

## Проверка результата

1. Запомнить эпоху последнего отказа: `grep ... | grep -o 'audit([0-9]*' | sort -n | tail -1`.
2. Подождать 1–2 цикла воспроизведения (Portainer ~5 мин, pid-файл ~1 мин).
3. Убедиться, что новых отказов нет: тот же grep, эпохи не растут.
4. Закрыть алерты/кейсы IRIS с вердиктом «причина устранена».

## Что НЕ делать

- Не ставить `setenforce 0` / permissive «на время» — забудется, а лаборатория
  теряет детект обхода политик (у нас на это завязано правило корреляции).
- Не собирать `audit2allow -a` по всему логу — в модуль попадёт мусор
  (включая чужие процессы). Всегда фильтровать по comm=/tcontext паттерна.
