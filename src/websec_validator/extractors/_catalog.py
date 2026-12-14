"""Shared static stack catalogs extracted to avoid stack <-> profiles cycles."""

from __future__ import annotations

NODE_FRAMEWORKS = {
    "express": "express", "fastify": "fastify", "koa": "koa",
    "@nestjs/core": "nestjs", "next": "next", "@hapi/hapi": "hapi",
    "next-auth": "nextauth", "@remix-run": "remix", "svelte": "sveltekit",
    "@apollo/server": "apollo-graphql", "graphql": "graphql",
    "@angular/core": "angular", "react": "react", "react-native": "react-native",
}

PY_FRAMEWORKS = {
    "fastapi": "fastapi", "flask": "flask", "django": "django",
    "starlette": "starlette", "sanic": "sanic", "tornado": "tornado",
    "aiohttp": "aiohttp",
}

DATASTORES = {
    "pg": "postgres", "postgres": "postgres", "mysql": "mysql",
    "mysql2": "mysql", "mongodb": "mongo", "mongoose": "mongo",
    "@aws-sdk/client-dynamodb": "dynamodb", "@aws-sdk/lib-dynamodb": "dynamodb",
    "dynamodb": "dynamodb", "redis": "redis", "ioredis": "redis",
    "sqlite": "sqlite", "prisma": "prisma(sql)", "sequelize": "sql-orm",
    "typeorm": "sql-orm", "drizzle-orm": "sql-orm", "sqlalchemy": "sql-orm",
    "psycopg2": "postgres", "pymongo": "mongo", "boto3": "aws",
}
