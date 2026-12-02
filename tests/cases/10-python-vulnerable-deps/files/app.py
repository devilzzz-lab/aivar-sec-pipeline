import requests
import yaml


def fetch(url):
    return requests.get(url, timeout=5).text


def parse(text):
    return yaml.safe_load(text)
