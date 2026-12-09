# Dockerfile - campusconnect
# Image minimale, dependances verrouillees, utilisateur non-root,
# serveur de production (gunicorn) a la place du serveur de developpement Flask.

FROM python:3.12-slim-bookworm

WORKDIR /app

# Dependances d'abord : profite du cache Docker tant que requirements.txt
# ne change pas, sans devoir reinstaller a chaque modification du code.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Code de l'application
COPY . .

# Base de demonstration generee au build (donnees de laboratoire uniquement,
# jamais de secret reel dans cette couche).
RUN python init_db.py

# Utilisateur non privilegie : le conteneur ne doit jamais tourner en root.
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 5002

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5002/').status==200 else 1)"

# gunicorn remplace "app.run(debug=True, ...)" : le mode debug de Flask ne
# doit jamais etre utilise dans une image destinee a tourner en continu.
CMD ["gunicorn", "--bind", "0.0.0.0:5002", "--workers", "2", "app:app"]
