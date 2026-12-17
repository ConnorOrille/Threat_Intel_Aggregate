import logging

from apscheduler.schedulers.blocking import BlockingScheduler

from app import create_app
from config import Config
from services.cisa_service import fetch_cisa_threats
from services.abuseipdb_service import fetch_abuseipdb_threats
from services.urlhaus_service import fetch_urlhaus_threats


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)

logger = logging.getLogger(__name__)


def run_feed_sync(app, feed_name, fetch_function):
    """Run a feed synchronization inside the Flask application context."""
    logger.info("Starting %s synchronization", feed_name)

    try:
        with app.app_context():
            result = fetch_function()

        if result['success']:
            logger.info(
                "%s synchronization completed: %s new threats, %s total",
                feed_name,
                result['added'],
                result['total']
            )
        else:
            logger.error(
                "%s synchronization failed: %s",
                feed_name,
                result['error']
            )

    except Exception:
        logger.exception("%s synchronization raised an exception", feed_name)


def configure_scheduler(scheduler, app):
    """Register scheduled synchronization jobs."""
    feeds = [
        ('cisa', fetch_cisa_threats, Config.CISA_SYNC_HOURS),
        ('abuseipdb', fetch_abuseipdb_threats, Config.ABUSEIPDB_SYNC_HOURS),
        ('urlhaus', fetch_urlhaus_threats, Config.URLHAUS_SYNC_HOURS),
    ]

    for feed_name, fetch_function, interval_hours in feeds:
        if interval_hours <= 0:
            raise ValueError(
                f"{feed_name} synchronization interval must be positive"
            )

        scheduler.add_job(
            run_feed_sync,
            trigger='interval',
            hours=interval_hours,
            args=[app, feed_name, fetch_function],
            id=f'{feed_name}_sync',
            replace_existing=True,
            max_instances=1,
            coalesce=True,
            misfire_grace_time=3600
        )

        logger.info(
            "Scheduled %s synchronization every %s hour(s)",
            feed_name,
            interval_hours
        )

    return scheduler


def start_scheduler():
    """Start scheduled synchronization for all threat feeds."""
    app = create_app()
    scheduler = configure_scheduler(BlockingScheduler(), app)

    logger.info("Starting threat intelligence scheduler")

    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        logger.info("Shutting down threat intelligence scheduler")
        scheduler.shutdown()


if __name__ == '__main__':
    start_scheduler()
