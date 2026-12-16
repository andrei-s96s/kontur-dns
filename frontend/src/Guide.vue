<template>
  <div class="guide">
    <nav class="panel guide-panel guide-toc" aria-label="Содержание руководства">
      <strong>Перейти к разделу</strong>
      <ul>
        <li><a href="#guide-client">Подключить клиентов</a></li>
        <li><a href="#guide-nodes">Проверить узлы DNS</a></li>
        <li><a href="#guide-diagnostics">Найти причину ошибки</a></li>
        <li><a href="#guide-integrations">Настроить интеграции</a></li>
        <li><a href="#guide-backup">Сохранить копию</a></li>
        <li><a href="#guide-updates">Подготовить обновление</a></li>
      </ul>
    </nav>

    <section class="panel guide-panel" aria-labelledby="guide-client">
      <h2 id="guide-client" tabindex="-1">Подключить клиентов к DNS</h2>
      <ol>
        <li>С тестового клиента запросите у выбранного узла внешнее имя и запись вашей локальной зоны. Проверьте оба протокола: UDP и TCP на порту 53. Раздел «DNS Client» проверяет резолвер из панели, а не сетевой путь от клиента.</li>
        <li>Укажите адрес узла в DHCP или в настройках тестового устройства. Обновите параметры сети и повторите проверку уже без явного указания DNS-сервера. Только затем меняйте настройки для остальных клиентов.</li>
        <li>Для DoT (853) или DoH (8443, путь <code>/dns-query</code>) включите нужный транспорт и дождитесь статуса «Слушает» в разделе «Режим DNS». Укажите имя из сертификата и проверьте доверие к нему на клиенте.</li>
      </ol>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-nodes">
      <h2 id="guide-nodes" tabindex="-1">Мастер, реплика и состояние узлов</h2>
      <p>Правила, учётные записи и интеграции меняются на мастере. В «Узлах DNS» сверяйте версию узлов, состояние синхронизации и сертификаты. Зелёный статус панели не заменяет запрос DNS с клиентской сети.</p>
      <p>Наличие реплики не гарантирует переключения. Если указаны два DNS-адреса, порядок их использования зависит от клиента. На изолированном стенде проверьте разрешение имён при недоступности каждого узла и после его возврата.</p>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-diagnostics">
      <h2 id="guide-diagnostics" tabindex="-1">Диагностика: ответ DNS или потеря события?</h2>
      <dl class="guide-signals">
        <div><dt>Нет ответа</dt><dd>Проверьте адрес сервера, маршрут и доступность UDP/TCP 53 с клиента.</dd></div>
        <div><dt><code>SERVFAIL</code></dt><dd>Узел ответил, но не смог разрешить имя. Сверьте время ошибки с журналами; проверьте вышестоящий DNS, правило пересылки и состояние DNSSEC.</dd></div>
        <div><dt>Потери событий с запуска</dt><dd>Это накопительный счётчик событий аналитики, отброшенных из буфера, а не потерянных DNS-ответов. Сравните два замера за интервал. Если число растёт, проверьте очередь доставки, свободное место и доступность ClickHouse.</dd></div>
      </dl>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-integrations">
      <h2 id="guide-integrations" tabindex="-1">Интеграции</h2>
      <ul>
        <li><strong>AD/LDAP:</strong> проверьте зашифрованное подключение к каталогу и вход тестовой учётной записью. Не закрывайте рабочую сессию локального администратора, пока не проверите новый вход.</li>
        <li><strong>SIEM:</strong> после настройки отправки вызовите тестовое событие и убедитесь, что получатель его принял и корректно разобрал.</li>
        <li><strong>ClickHouse:</strong> для аналитики проверьте подключение и появление свежих событий в журнале. Разрешение имён проверяйте отдельно.</li>
      </ul>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-backup">
      <h2 id="guide-backup" tabindex="-1">Резервная копия и восстановление</h2>
      <p>В «Копии и восстановление» создайте зашифрованную полную копию перед обновлением или миграцией. Храните архив вне узла, а парольную фразу отдельно. Не рассчитывайте на этот архив как на резервную копию базы ClickHouse: планируйте её копирование отдельно.</p>
      <p>Сначала проверьте архив, затем выполните пробное восстановление на отдельном стенде. После восстановления снова войдите в панель и проверьте настройки и ответы DNS.</p>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-updates">
      <h2 id="guide-updates" tabindex="-1">Порядок безопасного обновления</h2>
      <ol>
        <li>Прочитайте примечания к целевому выпуску, проверьте поддерживаемый путь обновления и SHA‑256 файлов. Сохраните резервную копию и подготовьте откат.</li>
        <li>Сначала проверьте выпуск на стенде. Не обновляйте оба рабочих узла одновременно: порядок зависит от схемы установки и совместимости версий.</li>
        <li>После каждого шага проверьте вход в панель, UDP/TCP, локальные и внешние имена, используемые DoT/DoH, синхронизацию и свежие события. Не переходите к следующему узлу, если проверка не прошла.</li>
      </ol>
      <p>Не понижайте версию кластера alpha.16 до alpha.15 поверх существующей установки: alpha.15 не поддерживает её кластерный протокол. Используйте совместимый выпуск или заранее проверенное восстановление из копии до обновления.</p>
    </section>
  </div>
</template>

<style scoped>
.guide { display: grid; gap: 1rem; max-width: 76ch; }
.guide-panel { padding: clamp(1rem, 3vw, 1.5rem); line-height: 1.65; }
.guide-panel h2 { margin: 0 0 .65rem; scroll-margin-top: 5rem; }
.guide-panel p, .guide-panel ul, .guide-panel ol, .guide-signals { margin: 0; }
.guide-panel p + p, .guide-panel li + li, .guide-signals div + div { margin-top: .6rem; }
.guide-panel ul, .guide-panel ol { padding-inline-start: 1.4em; }
.guide-toc ul { margin-top: .6rem; }
.guide-toc a { color: inherit; text-decoration: underline; text-underline-offset: .2em; }
.guide-signals dt { font-weight: 700; }
.guide-signals dd { margin-inline-start: 0; }
</style>
