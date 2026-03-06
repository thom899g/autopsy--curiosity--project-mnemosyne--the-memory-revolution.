#!/usr/bin/env python3
"""
Project Mnemosyne: System Memory Auditor
Production-grade system auditor with advanced memory optimization and Firebase integration.
"""

import os
import sys
import logging
import signal
import traceback
from dataclasses import dataclass, asdict, field
from typing import Dict, List, Optional, Tuple, Set, Any
from datetime import datetime
import json
import subprocess
import time

# Core dependencies - all standard libraries
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    logging.warning("psutil not available - process monitoring limited")

# Firebase Admin SDK
try:
    import firebase_admin
    from firebase_admin import credentials, firestore
    FIREBASE_AVAILABLE = True
except ImportError:
    FIREBASE_AVAILABLE = False
    logging.warning("firebase_admin not available - Firebase features disabled")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('/var/log/mnemosyne_auditor.log', mode='a')
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class ProcessAuditResult:
    """Structured audit result for each process with comprehensive metadata"""
    pid: int
    name: str
    memory_mb: float
    cpu_percent: float
    essential: bool
    optimization_target: str  # 'keep', 'kill', 'rewrite', 'monitor'
    rewrite_language: Optional[str] = None  # 'rust', 'go', 'c', or None
    recommendation_reason: str = ""
    risk_score: float = 0.0  # 0-100 scale
    last_updated: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for Firebase serialization"""
        result = asdict(self)
        # Ensure all values are JSON serializable
        result['last_updated'] = self.last_updated
        return result

class SystemAuditor:
    """Production-grade system auditor with comprehensive error handling"""
    
    # Essential processes that must never be killed (case-insensitive)
    ESSENTIAL_PROCESSES: Set[str] = {
        'systemd', 'init', 'kernel', 'sshd', 'firebase', 
        'python', 'node', 'docker', 'postgres', 'redis',
        'nginx', 'apache', 'mysql', 'mongodb', 'supervisor',
        'cron', 'systemd-journald', 'systemd-logind', 'dbus',
        'networkmanager', 'NetworkManager', 'wpa_supplicant'
    }
    
    # Critical kernel threads (prefixed with brackets)
    KERNEL_THREADS: Set[str] = {
        'kthreadd', 'ksoftirqd', 'kworker', 'rcu_sched', 
        'rcu_bh', 'migration', 'watchdog'
    }
    
    # Processes that are candidates for Rust/Go rewrite
    REWRITE_CANDIDATES: Dict[str, Dict[str, Any]] = {
        'python': {'target': 'rust', 'threshold_mb': 100, 'priority': 'high'},
        'node': {'target': 'go', 'threshold_mb': 200, 'priority': 'medium'},
        'java': {'target': 'rust', 'threshold_mb': 500, 'priority': 'high'},
        'php': {'target': 'go', 'threshold_mb': 150, 'priority': 'medium'},
        'ruby': {'target': 'rust', 'threshold_mb': 120, 'priority': 'medium'}
    }
    
    # Processes to always kill (malware/bad actors)
    BLACKLIST_PROCESSES: Set[str] = {
        'miner', 'xmrig', 'cpuminer', 'monero', 'backdoor',
        'keylogger', 'ransomware', 'malware'
    }
    
    def __init__(self, firestore_client=None, dry_run: bool = True):
        """
        Initialize auditor with Firebase integration
        
        Args:
            firestore_client: Optional pre-configured Firestore client
            dry_run: If True, only simulate actions (recommended for production)
        """
        self.dry_run = dry_run
        self.audit_results: List[ProcessAuditResult] = []
        self.total_memory_reclaimed = 0.0
        self.total_processes_analyzed = 0
        self.killed_processes: List[int] = []
        self.firestore_client = firestore_client
        self.audit_id = f"audit_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        # Initialize Firebase if available and not provided
        if not self.firestore_client and FIREBASE_AVAILABLE:
            try:
                self._initialize_firebase()
                logger.info("Firebase Firestore initialized successfully")
            except Exception as e:
                logger.warning(f"Firebase initialization failed: {e}. Using local mode.")
                self.firestore_client = None
        
        # Verify psutil availability
        if not PSUTIL_AVAILABLE:
            logger.error("psutil not installed. Install with: pip install psutil")
            raise ImportError("psutil is required for process monitoring")
    
    def _initialize_firebase(self) -> None:
        """Initialize Firebase Admin SDK with error handling"""
        try:
            # Check for existing Firebase app
            if not firebase_admin._apps:
                # Try multiple credential sources
                credential_sources = [
                    os.getenv('GOOGLE_APPLICATION_CREDENTIALS'),
                    '/etc/firebase/service-account.json',