
from flask import Blueprint, jsonify
from flask_jwt_extended import jwt_required

from services.cisa_service import fetch_cisa_threats
from services.abuseipdb_service import fetch_abuseipdb_threats
from services.urlhaus_service import fetch_urlhaus_threats

bp = Blueprint('feeds', __name__, url_prefix='/api/feeds')


@bp.route('/fetch/cisa', methods=['POST'])
@jwt_required()
def fetch_cisa():
    """Manually trigger CISA feed fetch"""
    result = fetch_cisa_threats()

    if result['success']:
        return jsonify({
            'message': 'CISA threats fetched successfully',
            'added': result['added'],
            'total': result['total']
        })

    return jsonify({'error': result['error']}), 500


@bp.route('/fetch/abuseipdb', methods=['POST'])
@jwt_required()
def fetch_abuseipdb():
    """Manually trigger AbuseIPDB feed fetch"""
    result = fetch_abuseipdb_threats()

    if result['success']:
        return jsonify({
            'message': 'AbuseIPDB threats fetched successfully',
            'added': result['added'],
            'total': result['total']
        })

    return jsonify({'error': result['error']}), 500


@bp.route('/fetch/urlhaus', methods=['POST'])
@jwt_required()
def fetch_urlhaus():
    """Manually trigger URLhaus feed fetch"""
    result = fetch_urlhaus_threats()

    if result['success']:
        return jsonify({
            'message': 'URLhaus threats fetched successfully',
            'added': result['added'],
            'total': result['total']
        })

    return jsonify({'error': result['error']}), 500


@bp.route('/sources', methods=['GET'])
@jwt_required()
def get_sources():
    """Get list of available threat feed sources"""
    sources = [
        {
            'id': 'cisa',
            'name': 'CISA Known Exploited Vulnerabilities',
            'description': 'Official US government list',
            'type': 'vulnerability',
            'requires_api_key': False
        },
        {
            'id': 'abuseipdb',
            'name': 'AbuseIPDB',
            'description': 'Reported malicious IP addresses',
            'type': 'malicious_ip',
            'requires_api_key': True
        },
        {
            'id': 'urlhaus',
            'name': 'URLhaus',
            'description': 'Malicious URLs associated with malware',
            'type': 'malware_url',
            'requires_api_key': False
        }
    ]

    return jsonify({'sources': sources})
