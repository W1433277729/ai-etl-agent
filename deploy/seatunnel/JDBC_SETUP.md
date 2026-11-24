# SeaTunnel 真实 JDBC 数据面所需插件与驱动

> 官方 `apache/seatunnel:3.1.0` 镜像已内置 `connector-jdbc-3.1.0.jar`、
> MySQL 驱动（`mysql-connector-java-8.0.27.jar`）与 PostgreSQL 驱动
> （`postgresql-42.4.3.jar`），默认 `docker compose up -d` 即可获得真实 JDBC
> 数据面，无需手工挂载。以下步骤仅用于自定义镜像或替换驱动版本。

本目录与 `connectors/` 是给 **模式 C（真实 MySQL/PostgreSQL 数据面）** 预留的单文件挂载点。
未放入文件时无需取消 `deploy/docker-compose.yml` 中的注释，容器仍可正常启动（只影响真实 JDBC 作业）。

## 1. JDBC 驱动（放入 `lib/`）

SeaTunnel 3.x 的 JDBC connector 要求驱动 jar 位于 `${SEATUNNEL_HOME}/lib/`
（见 [JDBC 连接器文档](https://github.com/apache/seatunnel/blob/9cd7defe84e27c725ecf6dcf588be94f63477d4a/docs/en/connectors/source/Jdbc.md)）。

```powershell
cd deploy\seatunnel\lib
Invoke-WebRequest -Uri "https://repo1.maven.org/maven2/com/mysql/mysql-connector-j/8.4.0/mysql-connector-j-8.4.0.jar" -OutFile mysql-connector-j-8.4.0.jar
Invoke-WebRequest -Uri "https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.4/postgresql-42.7.4.jar" -OutFile postgresql-42.7.4.jar
```

然后在 `deploy/docker-compose.yml` 的 `seatunnel-zeta.volumes` 中取消对应两行注释，执行：

```powershell
docker compose -f deploy/docker-compose.yml up -d seatunnel-zeta
```

## 2. JDBC Connector 插件（放入 `connectors/`，仅当镜像未内置时）

先检查镜像是否已有：

```powershell
docker exec etl-seatunnel-zeta ls /opt/seatunnel/connectors | Select-String -Pattern "jdbc"
```

若缺失，从 SeaTunnel 3.1.0 发行包或 Maven 获取与镜像同版本的
`connector-jdbc-3.1.0.jar`，放入本目录并在 compose 中取消对应注释。

## 3. 说明

- 使用单文件挂载而不是整目录挂载：整目录会覆盖镜像自带的 `lib/` 与 `connectors/`，导致引擎无法启动。
- 驱动/插件版本必须与 SeaTunnel 镜像版本（当前 `apache/seatunnel:3.1.0`）匹配。
- 这些 jar 含第三方代码，是否入库请按团队许可证策略决定；默认 `.gitignore` 不忽略它们。
