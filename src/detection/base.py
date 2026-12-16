
from abc import ABC, abstractmethod

from src.detection.models import DetectionFinding


class DetectionRule(ABC):
    """
    Base interface for all detection rules.
    """

    rule_id = None
    rule_name = None

    @abstractmethod
    def detect(self, events):
        """
        Analyze normalized events.

        Returns:
            A list of DetectionFinding objects.
        """
        raise NotImplementedError
