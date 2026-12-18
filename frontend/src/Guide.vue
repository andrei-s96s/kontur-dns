<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { t } from './locale'

const guide = ref<HTMLElement>()

function revealTopic() {
  const hash = window.location.hash
  if (!hash.startsWith('#guide-')) return
  const heading = document.getElementById(hash.slice(1))
  if (!heading || !guide.value?.contains(heading)) return
  heading.scrollIntoView()
  heading.focus({ preventScroll: true })
}

onMounted(() => {
  window.addEventListener('hashchange', revealTopic)
  revealTopic()
})
onUnmounted(() => window.removeEventListener('hashchange', revealTopic))
</script>

<template>
  <div ref="guide" class="guide">
    <nav class="panel guide-panel guide-toc" :aria-label="t('Содержание руководства')">
      <strong>{{ t('Перейти к разделу') }}</strong>
      <ul>
        <li><a href="#guide-client">{{ t('Подключить клиентов') }}</a></li>
        <li><a href="#guide-nodes">{{ t('Проверить узлы DNS') }}</a></li>
        <li><a href="#guide-diagnostics">{{ t('Найти причину ошибки') }}</a></li>
        <li><a href="#guide-integrations">{{ t('Настроить интеграции') }}</a></li>
        <li><a href="#guide-backup">{{ t('Сохранить копию') }}</a></li>
        <li><a href="#guide-updates">{{ t('Подготовить обновление') }}</a></li>
      </ul>
    </nav>

    <div class="guide-body">
    <section class="panel guide-panel" aria-labelledby="guide-client">
      <h2 id="guide-client" tabindex="-1">{{ t('Подключить клиентов к DNS') }}</h2>
      <ol>
        <li>{{ t('С тестового клиента запросите у выбранного узла внешнее имя и запись вашей локальной зоны. Проверьте оба протокола: UDP и TCP на порту 53. Раздел «DNS Client» проверяет резолвер из панели, а не сетевой путь от клиента.') }}</li>
        <li>{{ t('Укажите адрес узла в DHCP или в настройках тестового устройства. Обновите параметры сети и повторите проверку уже без явного указания DNS-сервера. Только затем меняйте настройки для остальных клиентов.') }}</li>
        <li>{{ t('Для DoT (853) или DoH (8443, путь ') }}<code>/dns-query</code>{{ t(') включите нужный транспорт и дождитесь статуса «Слушает» в разделе «Режим DNS». Укажите имя из сертификата и проверьте доверие к нему на клиенте.') }}</li>
      </ol>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-nodes">
      <h2 id="guide-nodes" tabindex="-1">{{ t('Мастер, реплика и состояние узлов') }}</h2>
      <p>{{ t('Правила, учётные записи и интеграции меняются на мастере. В «Узлах DNS» сверяйте версию узлов, состояние синхронизации и сертификаты. Зелёный статус панели не заменяет запрос DNS с клиентской сети.') }}</p>
      <p>{{ t('Наличие реплики не гарантирует переключения. Если указаны два DNS-адреса, порядок их использования зависит от клиента. На изолированном стенде проверьте разрешение имён при недоступности каждого узла и после его возврата.') }}</p>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-diagnostics">
      <h2 id="guide-diagnostics" tabindex="-1">{{ t('Диагностика: ответ DNS или потеря события?') }}</h2>
      <dl class="guide-signals">
        <div><dt>{{ t('Нет ответа') }}</dt><dd>{{ t('Проверьте адрес сервера, маршрут и доступность UDP/TCP 53 с клиента.') }}</dd></div>
        <div><dt><code>SERVFAIL</code></dt><dd>{{ t('Узел ответил, но не смог разрешить имя. Сверьте время ошибки с журналами; проверьте вышестоящий DNS, правило пересылки и состояние DNSSEC.') }}</dd></div>
        <div><dt>{{ t('Потери событий с запуска') }}</dt><dd>{{ t('Это накопительный счётчик событий аналитики, отброшенных из буфера, а не потерянных DNS-ответов. Сравните два замера за интервал. Если число растёт, проверьте очередь доставки, свободное место и доступность ClickHouse.') }}</dd></div>
      </dl>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-integrations">
      <h2 id="guide-integrations" tabindex="-1">{{ t('Интеграции') }}</h2>
      <ul>
        <li><strong>AD/LDAP:</strong>{{ t(' проверьте зашифрованное подключение к каталогу и вход тестовой учётной записью. Не закрывайте рабочую сессию локального администратора, пока не проверите новый вход.') }}</li>
        <li><strong>SIEM:</strong>{{ t(' после настройки отправки вызовите тестовое событие и убедитесь, что получатель его принял и корректно разобрал.') }}</li>
        <li><strong>ClickHouse:</strong>{{ t(' для аналитики проверьте подключение и появление свежих событий в журнале. Разрешение имён проверяйте отдельно.') }}</li>
      </ul>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-backup">
      <h2 id="guide-backup" tabindex="-1">{{ t('Резервная копия и восстановление') }}</h2>
      <p>{{ t('В «Копии и восстановление» создайте зашифрованную полную копию перед обновлением или миграцией. Храните архив вне узла, а парольную фразу отдельно. Не рассчитывайте на этот архив как на резервную копию базы ClickHouse: планируйте её копирование отдельно.') }}</p>
      <p>{{ t('Сначала проверьте архив, затем выполните пробное восстановление на отдельном стенде. После восстановления снова войдите в панель и проверьте настройки и ответы DNS.') }}</p>
    </section>

    <section class="panel guide-panel" aria-labelledby="guide-updates">
      <h2 id="guide-updates" tabindex="-1">{{ t('Порядок безопасного обновления') }}</h2>
      <ol>
        <li>{{ t('Прочитайте примечания к целевому выпуску, проверьте поддерживаемый путь обновления и SHA‑256 файлов. Сохраните резервную копию и подготовьте откат.') }}</li>
        <li>{{ t('Сначала проверьте выпуск на стенде. В паре обновите реплику, проверьте синхронизацию и доставку событий, затем обновите мастер.') }}</li>
        <li>{{ t('После каждого шага проверьте вход в панель, UDP/TCP, локальные и внешние имена, используемые DoT/DoH, синхронизацию и свежие события. Не переходите к следующему узлу, если проверка не прошла.') }}</li>
      </ol>
      <p>{{ t('Не понижайте версию кластера alpha.16 до alpha.15 поверх существующей установки: alpha.15 не поддерживает её кластерный протокол. Используйте совместимый выпуск или заранее проверенное восстановление из копии до обновления.') }}</p>
    </section>
    </div>
  </div>
</template>

<style scoped>
.guide { width: 100%; display: grid; gap: 18px; align-items: start; container-type: inline-size; }
.guide-body { display: grid; gap: 16px; min-width: 0; }
.guide-panel { padding: clamp(16px, 2vw, 26px); font: 400 15px/1.6 var(--sans); overflow-wrap: anywhere; }
.guide-panel :is(p, ul, ol, dl, dt, dd, code) { margin: 0; font: inherit; color: inherit; letter-spacing: normal; }
.guide-panel h2 { font: 600 19px/1.35 var(--sans); margin: 0 0 12px; scroll-margin-top: 5rem; }
.guide-panel h2:target { color: var(--accent); }
.guide-panel :is(strong, code, dt) { font-weight: 600; }
.guide-panel :is(p, ul, ol) + p, .guide-panel li + li { margin-top: 8px; }
.guide-panel :is(ul, ol) { padding-inline-start: 1.35em; }
.guide-panel li::marker { color: var(--muted); }
.guide-toc ul { display: flex; flex-wrap: wrap; gap: 8px 20px; margin-top: 12px; list-style: none; padding: 0; }
.guide-toc li + li { margin: 0; }
.guide-toc a { display: block; color: var(--accent); text-decoration: none; font-size: 14px; }
.guide-toc a:is(:hover, :focus-visible) { text-decoration: underline; text-underline-offset: 3px; }
.guide-signals > div { display: grid; gap: 4px 20px; }
.guide-signals > div + div { border-top: 1px solid var(--line); margin-top: 12px; padding-top: 12px; }
@container (min-width: 720px) {
  .guide-signals > div { grid-template-columns: minmax(145px, 22%) minmax(0, 1fr); }
}
@media (min-width: 1220px) {
  .guide { grid-template-columns: clamp(226px, 18vw, 282px) minmax(0, 1fr); }
  .guide-toc { position: sticky; top: 84px; padding: 20px; }
  .guide-toc ul { display: grid; gap: 0; }
  .guide-toc a { padding: 7px 0; }
}
</style>
